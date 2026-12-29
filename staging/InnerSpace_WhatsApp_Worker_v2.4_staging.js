/*
=========================================================
InnerSpace WhatsApp Backend
Version: 2.4 - Coexistence completion event and safe phone-number ID resolution
Date: 18 December 2026

Preserves:
- GET /health and POST /exchange-code
- Graph API v23.0 authorization-code exchange
- AES-GCM token storage format: v1:<IV>:<ciphertext>
- Existing whatsapp_connections and connection_logs tables
- Existing website request fields and response contract

Improvements:
- Handles Coexistence v4 / Session Info v3, where the finish event may provide only waba_id
- Resolves a missing phone_number_id using Meta Graph API GET /{WABA-ID}/phone_numbers
- Refuses ambiguous WABAs with zero or multiple phone numbers; never guesses
- Saves a pending connection before WABA subscription
- Reuses an existing row for the same WABA + phone number
- Marks a connection connected only after Meta confirms subscription
- Records failed subscription attempts without losing the encrypted token
- Uses request references and avoids logging secrets or request bodies

Required bindings/secrets:
- META_APP_ID
- META_APP_SECRET
- TOKEN_ENCRYPTION_KEY (Base64-encoded 32-byte key)
- INNERSPACE_DB (D1 binding)

Important:
The D1 database has a UNIQUE index on (waba_id, phone_number_id).
If simultaneous requests race to insert the same account, the Worker
re-reads and reuses the winning row instead of treating the conflict
as a generic database failure. The index was created separately in D1.
=========================================================
*/

const GRAPH_VERSION = "v23.0";
const ALLOWED_ORIGIN = "https://innerspace-coexistence-preview.pages.dev";
const ALLOWED_PREVIEW_ORIGINS = new Set([
  ALLOWED_ORIGIN,
  "https://coexistence-staging-backend-wiring-v1.innerspace-coexistence-preview.pages.dev",
  "https://coexistence-staging-cors-fix-v1.innerspace-coexistence-preview.pages.dev",
  "https://coexistence-staging-cors-fix.innerspace-coexistence-preview.pages.dev"
]);

// Allow only this Pages project: stable domain, named staging branch,
// and immutable hexadecimal deployment URLs.
function isAllowedOrigin(origin) {
  if (!origin) return false;
  return ALLOWED_PREVIEW_ORIGINS.has(origin) ||
    /^https:\/\/[a-f0-9]{8,}\.innerspace-coexistence-preview\.pages\.dev$/i.test(origin);
}

function corsOrigin(origin) {
  return isAllowedOrigin(origin) ? origin : ALLOWED_ORIGIN;
}

function json(data, status = 200, origin = null) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": corsOrigin(origin),
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Vary": "Origin"
    }
  });
}

function makeRequestId() {
  return crypto.randomUUID();
}

function logDiagnostic(requestId, stage, error, extra = {}) {
  console.error(JSON.stringify({
    request_id: requestId,
    stage,
    timestamp: new Date().toISOString(),
    error_type: error instanceof Error ? error.name : "UnknownError",
    ...extra
  }));
}

function logMetaError(requestId, stage, httpStatus, data) {
  const metaError = data && data.error ? data.error : {};
  console.error(JSON.stringify({
    request_id: requestId,
    stage,
    timestamp: new Date().toISOString(),
    http_status: httpStatus,
    meta_error_code: metaError.code ?? null,
    meta_error_subcode: metaError.error_subcode ?? null,
    meta_error_type: metaError.type ?? null
  }));
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

// Compatibility-critical: preserve v1:<IV>:<ciphertext>.
async function encryptToken(token, secret) {
  let keyBytes;
  try {
    keyBytes = Uint8Array.from(atob(secret), c => c.charCodeAt(0));
  } catch {
    throw new Error("Invalid encryption key format");
  }

  if (keyBytes.length !== 32) {
    throw new Error("Invalid encryption key length");
  }

  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(token)
  );

  return `v1:${toBase64(iv)}:${toBase64(new Uint8Array(encrypted))}`;
}

function normalizePhoneNumber(value) {
  return String(value || "").replace(/\D/g, "");
}

function validateBusinessDetails(body) {
  const businessName = String(body.business_name || "").trim();
  const ownerName = String(body.owner_name || "").trim();
  const email = String(body.email || "").trim();
  const phone = String(body.phone_number || "").trim();

  if (businessName.length < 2 || businessName.length > 200 ||
      /[\x00-\x1F\x7F]/.test(businessName)) {
    return { error: "Please enter a valid business name.", code: "INVALID_BUSINESS_NAME" };
  }
  if (ownerName.length < 2 || ownerName.length > 200 ||
      /[\x00-\x1F\x7F]/.test(ownerName)) {
    return { error: "Please enter a valid owner's name.", code: "INVALID_OWNER_NAME" };
  }
  if (email.length > 200 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { error: "Please enter a valid email address.", code: "INVALID_EMAIL" };
  }
  if (phone.length < 7 || phone.length > 25 || !/^\+?[\d\s().-]+$/.test(phone)) {
    return {
      error: "Please enter a valid phone number, including country code.",
      code: "INVALID_PHONE_NUMBER"
    };
  }
  return null;
}

async function readJsonResponse(response) {
  try {
    return await response.json();
  } catch {
    return {};
  }
}

// Never return Meta's raw error message to the browser. Meta error text can
// contain request details or other information that should remain server-side.
function authorizationErrorMessage(metaError) {
  const code = Number(metaError && metaError.code);
  if (code === 190) return "Meta says the authorization code is invalid or expired. Please restart WhatsApp signup.";
  if (code === 10 || code === 200) return "The required WhatsApp permissions may be missing. Please review the permissions and reconnect.";
  if (code === 100) return "Meta rejected the authorization details. Please restart WhatsApp signup.";
  if (code === 17 || code === 4 || code === 613) return "Meta is temporarily limiting requests. Please wait a few minutes and try again.";
  return "Meta could not complete WhatsApp authorization. Please try connecting again. If the problem continues, contact support with the reference number.";
}

function subscriptionErrorMessage(metaError) {
  const code = Number(metaError && metaError.code);
  if (code === 190) return "Meta rejected the access token. Please restart WhatsApp signup.";
  if (code === 10 || code === 200) return "The required WhatsApp Business permissions may be missing. Please review the permissions and reconnect.";
  if (code === 100) return "Meta could not access this WhatsApp Business Account. Please check the account and reconnect.";
  if (code === 17 || code === 4 || code === 613) return "Meta is temporarily limiting requests. Please wait a few minutes and try again.";
  return "Meta authorized the account but could not subscribe it to WhatsApp updates. Please contact support with the reference number.";
}

async function exchangeCode(code, env) {
  const params = new URLSearchParams({
    client_id: env.META_APP_ID,
    client_secret: env.META_APP_SECRET,
    code
  });
  const response = await fetch(
    `https://graph.facebook.com/${GRAPH_VERSION}/oauth/access_token?${params}`
  );
  const data = await readJsonResponse(response);
  return { response, data };
}

async function resolvePhoneNumberId(wabaId, accessToken, requestedPhoneNumberId = "") {
  // Read-only lookup. Follow Meta pagination, but only follow HTTPS links on
  // graph.facebook.com. Stop safely if pagination cannot be completed.
  let nextUrl = new URL(`https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(wabaId)}/phone_numbers`);
  nextUrl.searchParams.set("fields", "id,display_phone_number,verified_name");
  nextUrl.searchParams.set("limit", "100");

  const validNumbers = [];
  const seenUrls = new Set();
  const maxPages = 20;

  for (let page = 0; nextUrl && page < maxPages; page++) {
    const currentUrl = nextUrl.toString();
    if (seenUrls.has(currentUrl)) {
      return { success: false, lookupIncomplete: true, data: {}, phoneNumberId: null };
    }
    seenUrls.add(currentUrl);

    const response = await fetch(currentUrl, {
      method: "GET",
      headers: { Authorization: `Bearer ${accessToken}` }
    });
    const data = await readJsonResponse(response);

    if (!response.ok) {
      return { success: false, httpStatus: response.status, data, phoneNumberId: null };
    }

    const pageNumbers = Array.isArray(data.data) ? data.data : [];
    for (const item of pageNumbers) {
      if (item && /^\d{5,30}$/.test(String(item.id || ""))) {
        validNumbers.push(item);
      }
    }

    const pagingNext = data && data.paging && data.paging.next;
    if (!pagingNext) {
      nextUrl = null;
      break;
    }

    let candidate;
    try { candidate = new URL(pagingNext); } catch {
      return { success: false, lookupIncomplete: true, data: {}, phoneNumberId: null };
    }
    if (candidate.protocol !== "https:" || candidate.hostname !== "graph.facebook.com") {
      return { success: false, lookupIncomplete: true, data: {}, phoneNumberId: null };
    }
    nextUrl = candidate;
  }

  if (nextUrl) {
    return { success: false, lookupIncomplete: true, data: {}, phoneNumberId: null };
  }

  if (requestedPhoneNumberId) {
    const matches = validNumbers.filter(item => String(item.id) === requestedPhoneNumberId);
    if (matches.length !== 1) {
      return {
        success: false,
        notInWaba: matches.length === 0,
        ambiguous: matches.length > 1,
        count: validNumbers.length,
        data: {},
        phoneNumberId: null
      };
    }
    return {
      success: true,
      phoneNumberId: requestedPhoneNumberId,
      displayPhoneNumber: String(matches[0].display_phone_number || "")
    };
  }

  if (validNumbers.length !== 1) {
    return {
      success: false,
      ambiguous: validNumbers.length > 1,
      empty: validNumbers.length === 0,
      count: validNumbers.length,
      data: {},
      phoneNumberId: null
    };
  }

  return {
    success: true,
    phoneNumberId: String(validNumbers[0].id),
    displayPhoneNumber: String(validNumbers[0].display_phone_number || "")
  };
}

async function subscribeWaba(wabaId, accessToken) {
  const response = await fetch(
    `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(wabaId)}/subscribed_apps`,
    {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}` }
    }
  );
  const data = await readJsonResponse(response);
  const success = data.success === true || data.success === "true";
  return { success: response.ok && success, httpStatus: response.status, data };
}

function isUniqueConstraintError(error) {
  const message = String(error && error.message || error || "");
  return /unique constraint failed:\s*whatsapp_connections\.waba_id\s*,\s*whatsapp_connections\.phone_number_id/i.test(message);
}

async function writeConnectionLog(db, connectionId, eventType, message, requestId) {
  try {
    await db.prepare(`
      INSERT INTO connection_logs (
        connection_id, event_type, event_message
      ) VALUES (?, ?, ?)
    `).bind(connectionId, eventType, `${message} (ref: ${requestId})`).run();
  } catch (error) {
    // Audit-log failure must not undo a successfully saved connection.
    logDiagnostic(requestId, "connection_log_save", error);
  }
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");
    const respond = (data, status = 200) => json(data, status, origin);

    if (origin && !isAllowedOrigin(origin)) {
      return respond({
        success: false,
        error: "This website is not authorized to use this service.",
        error_code: "ORIGIN_NOT_ALLOWED"
      }, 403);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": corsOrigin(origin),
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type",
          "Access-Control-Max-Age": "86400",
          "Vary": "Origin"
        }
      });
    }

    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      const requestId = makeRequestId();
      try {
        await env.INNERSPACE_DB.prepare("SELECT 1").run();
        return respond({
          success: true,
          service: "InnerSpace WhatsApp Backend",
          database: "connected",
          status: "ready"
        });
      } catch (error) {
        logDiagnostic(requestId, "health_database_check", error);
        return respond({
          success: false,
          error: "The database is temporarily unavailable. Please try again shortly.",
          error_code: "DATABASE_UNAVAILABLE",
          reference: requestId
        }, 500);
      }
    }

    if (request.method !== "POST" || url.pathname !== "/exchange-code") {
      return respond({
        success: false,
        error: "The requested service was not found.",
        error_code: "ENDPOINT_NOT_FOUND"
      }, 404);
    }

    const requestId = makeRequestId();
    let stage = "request_validation";

    if (!isAllowedOrigin(origin)) {
      return respond({
        success: false,
        error: "Invalid request origin. Please reload the signup page.",
        error_code: "INVALID_REQUEST_ORIGIN",
        reference: requestId
      }, 403);
    }

    if (!env.META_APP_ID || !env.META_APP_SECRET ||
        !env.TOKEN_ENCRYPTION_KEY || !env.INNERSPACE_DB) {
      logDiagnostic(requestId, "backend_configuration", new Error("Missing required Worker configuration"));
      return respond({
        success: false,
        error: "The connection service is not configured correctly. Please contact support.",
        error_code: "BACKEND_CONFIGURATION_ERROR",
        reference: requestId
      }, 500);
    }

    try {
      const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
      if (!contentType.includes("application/json")) {
        return respond({
          success: false,
          error: "Invalid request format. Please reload the signup page and try again.",
          error_code: "INVALID_CONTENT_TYPE",
          reference: requestId
        }, 415);
      }

      const rawBody = await request.text();
      if (new TextEncoder().encode(rawBody).length > 10000) {
        return respond({
          success: false,
          error: "The signup request is too large. Please reload and try again.",
          error_code: "REQUEST_TOO_LARGE",
          reference: requestId
        }, 413);
      }

      let body;
      try {
        body = JSON.parse(rawBody);
      } catch {
        return respond({
          success: false,
          error: "The signup information could not be read. Please try again.",
          error_code: "INVALID_JSON",
          reference: requestId
        }, 400);
      }

      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return respond({
          success: false,
          error: "Invalid signup information. Please try again.",
          error_code: "INVALID_REQUEST_BODY",
          reference: requestId
        }, 400);
      }

      const validationError = validateBusinessDetails(body);
      if (validationError) {
        return respond({
          success: false,
          error: validationError.error,
          error_code: validationError.code,
          reference: requestId
        }, 400);
      }

      const code = body.code;
      const wabaId = String(body.waba_id || "");
      let phoneNumberId = String(body.phone_number_id || "");

      if (typeof code !== "string" || code.length < 10 || code.length > 4096) {
        return respond({
          success: false,
          error: "The Meta authorization code is missing or invalid. Please restart WhatsApp signup.",
          error_code: "INVALID_AUTHORIZATION_CODE",
          reference: requestId
        }, 400);
      }

      if (!/^\d{5,30}$/.test(wabaId) || (phoneNumberId && !/^\d{5,30}$/.test(phoneNumberId))) {
        return respond({
          success: false,
          error: "Meta did not provide valid WhatsApp account details. Please restart signup.",
          error_code: "INVALID_WHATSAPP_ACCOUNT_DETAILS",
          reference: requestId
        }, 400);
      }

      // 1. Exchange the one-time Meta authorization code.
      stage = "meta_authorization_exchange";
      let metaResult;
      try {
        metaResult = await exchangeCode(code, env);
      } catch (error) {
        logDiagnostic(requestId, stage, error);
        return respond({
          success: false,
          error: "We could not connect to Meta to authorize your WhatsApp account. Please try again shortly.",
          error_code: "META_CONNECTION_FAILED",
          reference: requestId
        }, 502);
      }

      const { response: metaResponse, data: metaData } = metaResult;
      if (!metaResponse.ok || !metaData.access_token) {
        logMetaError(requestId, stage, metaResponse.status, metaData);
        return respond({
          success: false,
          error: authorizationErrorMessage(metaData.error || {}),
          error_code: "META_AUTHORIZATION_FAILED",
          reference: requestId
        }, 400);
      }

      // 2. Coexistence v4 / Session Info v3 may return waba_id without
      //    phone_number_id. Resolve it with a read-only Meta lookup. Never
      //    create, migrate, or register a phone number here.
      // Verify a supplied ID belongs to this WABA as well; otherwise resolve
      // the only available number. No database write occurs before this check.
      stage = phoneNumberId ? "verify_phone_number_belongs_to_waba" : "resolve_coexistence_phone_number_id";
      let resolved;
      try {
        resolved = await resolvePhoneNumberId(wabaId, metaData.access_token, phoneNumberId);
      } catch (error) {
        logDiagnostic(requestId, stage, error);
        return respond({
          success: false,
          error: "Meta authorized the account, but we could not verify its WhatsApp phone number. No connection record was saved and no number was changed. Please try again or contact support with the reference number.",
          error_code: "PHONE_NUMBER_LOOKUP_FAILED",
          reference: requestId
        }, 502);
      }

      if (!resolved.success) {
        if (resolved.httpStatus) logMetaError(requestId, stage, resolved.httpStatus, resolved.data);
        const message = resolved.lookupIncomplete
          ? "We could not complete a safe phone-number verification with Meta. No connection record was saved and no number was changed. Please try again or contact support with the reference number."
          : resolved.notInWaba
            ? "The supplied WhatsApp phone number does not belong to the selected WhatsApp Business Account. No connection record was saved. Please restart signup."
            : resolved.ambiguous
              ? "This WhatsApp Business Account has multiple phone numbers. We need to identify the intended number before connecting it. No connection record was saved and no number was changed."
              : resolved.empty
                ? "Meta did not return a phone number for this WhatsApp Business Account. No connection record was saved and no number was changed. Please contact support with the reference number."
                : "We could not safely identify the WhatsApp phone number. No connection record was saved and no number was changed. Please try again or contact support with the reference number.";
        const errorCode = resolved.lookupIncomplete ? "PHONE_NUMBER_LOOKUP_INCOMPLETE"
          : resolved.notInWaba ? "PHONE_NUMBER_NOT_IN_WABA"
            : resolved.ambiguous ? "MULTIPLE_PHONE_NUMBERS_FOUND"
              : resolved.empty ? "NO_PHONE_NUMBER_FOUND" : "PHONE_NUMBER_LOOKUP_FAILED";
        return respond({ success: false, error: message, error_code: errorCode, reference: requestId }, 409);
      }
      // The form phone number must be the same number Meta returned for
      // the selected WABA/phone-number ID. Fail closed before any D1 write
      // or WABA subscription if Meta's number is missing or does not match.
      const submittedPhone = normalizePhoneNumber(body.phone_number);
      const metaPhone = normalizePhoneNumber(resolved.displayPhoneNumber);
      if (!submittedPhone || !metaPhone || submittedPhone !== metaPhone) {
        return respond({
          success: false,
          error: "The phone number entered in the form does not match the WhatsApp number selected in Meta. No connection record was saved and no number was changed. Please contact support before trying again.",
          error_code: "PHONE_NUMBER_MISMATCH",
          reference: requestId
        }, 409);
      }

      phoneNumberId = resolved.phoneNumberId;

      // 3. Encrypt using the existing, compatibility-critical format.
      stage = "token_encryption";
      let encryptedToken;
      try {
        encryptedToken = await encryptToken(metaData.access_token, env.TOKEN_ENCRYPTION_KEY);
      } catch (error) {
        logDiagnostic(requestId, stage, error);
        return respond({
          success: false,
          error: "Meta authorization succeeded, but secure token storage could not be prepared. Please contact support.",
          error_code: "TOKEN_ENCRYPTION_FAILED",
          reference: requestId
        }, 500);
      }

      const expiresIn = Number(metaData.expires_in);
      const expiresAt = Number.isFinite(expiresIn) && expiresIn > 0
        ? new Date(Date.now() + expiresIn * 1000).toISOString()
        : null;

      // 4. Find or create the D1 row BEFORE calling the subscription endpoint.
      //    This ensures a failed remote subscription still has a recoverable record.
      stage = "database_pending_save";
      const db = env.INNERSPACE_DB;
      const now = new Date().toISOString();
      let connectionId;
      let existing;

      try {
        existing = await db.prepare(`
          SELECT id
          FROM whatsapp_connections
          WHERE waba_id = ? AND phone_number_id = ?
          ORDER BY id DESC
          LIMIT 1
        `).bind(wabaId, phoneNumberId).first();

        if (existing && existing.id !== undefined && existing.id !== null) {
          connectionId = existing.id;
          await db.prepare(`
            UPDATE whatsapp_connections
            SET business_name = ?,
                owner_name = ?,
                email = ?,
                phone_number = ?,
                access_token_encrypted = ?,
                token_expires_at = ?,
                connection_status = 'pending',
                updated_at = ?
            WHERE id = ?
          `).bind(
            String(body.business_name).trim().slice(0, 200),
            String(body.owner_name).trim().slice(0, 200),
            String(body.email).trim().slice(0, 200),
            String(body.phone_number).trim().slice(0, 40),
            encryptedToken,
            expiresAt,
            now,
            connectionId
          ).run();
        } else {
          let inserted;
          try {
            inserted = await db.prepare(`
              INSERT INTO whatsapp_connections (
                business_name,
                owner_name,
                email,
                phone_number,
                waba_id,
                phone_number_id,
                access_token_encrypted,
                token_expires_at,
                connection_status
              )
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')
            `).bind(
              String(body.business_name).trim().slice(0, 200),
              String(body.owner_name).trim().slice(0, 200),
              String(body.email).trim().slice(0, 200),
              String(body.phone_number).trim().slice(0, 40),
              wabaId,
              phoneNumberId,
              encryptedToken,
              expiresAt
            ).run();

            connectionId = inserted.meta && inserted.meta.last_row_id;
            if (connectionId === undefined || connectionId === null) {
              throw new Error("D1 did not return the inserted connection ID");
            }
          } catch (insertError) {
            // Recover only from the expected UNIQUE-index race. Do not hide
            // unrelated D1 failures such as permissions, outages or SQL errors.
            if (!isUniqueConstraintError(insertError)) {
              throw insertError;
            }

            const racedRow = await db.prepare(`
              SELECT id
              FROM whatsapp_connections
              WHERE waba_id = ? AND phone_number_id = ?
              LIMIT 1
            `).bind(wabaId, phoneNumberId).first();

            if (!racedRow || racedRow.id === undefined || racedRow.id === null) {
              throw insertError;
            }

            connectionId = racedRow.id;
            existing = racedRow;
            await db.prepare(`
              UPDATE whatsapp_connections
              SET business_name = ?,
                  owner_name = ?,
                  email = ?,
                  phone_number = ?,
                  access_token_encrypted = ?,
                  token_expires_at = ?,
                  connection_status = 'pending',
                  updated_at = ?
              WHERE id = ?
            `).bind(
              String(body.business_name).trim().slice(0, 200),
              String(body.owner_name).trim().slice(0, 200),
              String(body.email).trim().slice(0, 200),
              String(body.phone_number).trim().slice(0, 40),
              encryptedToken,
              expiresAt,
              now,
              connectionId
            ).run();
          }
        }
      } catch (error) {
        logDiagnostic(requestId, stage, error);
        return respond({
          success: false,
          error: "Meta authorization succeeded, but we could not save a pending connection record. No WABA subscription was attempted. Please contact support with the reference number.",
          error_code: "DATABASE_PENDING_SAVE_FAILED",
          reference: requestId
        }, 500);
      }

      await writeConnectionLog(
        db, connectionId,
        existing ? "signup_retry_pending" : "signup_pending",
        "Meta authorization completed; connection saved as pending before WABA subscription",
        requestId
      );

      // 5. Subscribe this app to the client's WABA.
      stage = "waba_subscription";
      let subscription;
      try {
        subscription = await subscribeWaba(wabaId, metaData.access_token);
      } catch (error) {
        logDiagnostic(requestId, stage, error);
        // A network failure does not prove Meta rejected the request: Meta may
        // have accepted it while the response was lost. Keep the row pending
        // so it is not falsely labelled failed or connected; reconcile before
        // retrying the subscription operation.
        try {
          await db.prepare(`
            UPDATE whatsapp_connections
            SET connection_status = 'pending', updated_at = ?
            WHERE id = ?
          `).bind(new Date().toISOString(), connectionId).run();
        } catch (dbError) {
          logDiagnostic(requestId, "preserve_pending_after_ambiguous_subscription", dbError);
        }

        await writeConnectionLog(
          db, connectionId, "waba_subscription_outcome_unknown",
          "The subscription request outcome is unknown because the response could not be received; reconcile with Meta before retrying",
          requestId
        );

        return respond({
          success: false,
          error: "Meta authorization succeeded, but the subscription result could not be confirmed. The connection remains pending for verification. Please contact support with the reference number.",
          error_code: "META_SUBSCRIPTION_OUTCOME_UNKNOWN",
          connection_id: connectionId,
          reference: requestId
        }, 502);
      }

      if (!subscription.success) {
        logMetaError(requestId, stage, subscription.httpStatus, subscription.data);
        try {
          await db.prepare(`
            UPDATE whatsapp_connections
            SET connection_status = 'failed', updated_at = ?
            WHERE id = ?
          `).bind(new Date().toISOString(), connectionId).run();
        } catch (dbError) {
          logDiagnostic(requestId, "mark_failed_after_meta_rejection", dbError);
        }

        await writeConnectionLog(
          db, connectionId, "waba_subscription_failed",
          "Meta rejected the WABA subscription; encrypted connection retained for recovery",
          requestId
        );

        return respond({
          success: false,
          error: subscriptionErrorMessage(subscription.data.error || {}),
          error_code: "WABA_SUBSCRIPTION_FAILED",
          connection_id: connectionId,
          reference: requestId
        }, 502);
      }

      // 6. Only mark connected after Meta confirms subscription.
      stage = "database_mark_connected";
      try {
        await db.prepare(`
          UPDATE whatsapp_connections
          SET connection_status = 'connected', updated_at = ?
          WHERE id = ?
        `).bind(new Date().toISOString(), connectionId).run();
      } catch (error) {
        logDiagnostic(requestId, stage, error);
        await writeConnectionLog(
          db, connectionId, "subscription_succeeded_db_update_failed",
          "Meta subscription succeeded but D1 status update failed; reconciliation required",
          requestId
        );
        return respond({
          success: false,
          error: "Meta subscribed your WhatsApp account, but the final database update failed. The record needs reconciliation. Please contact support with the reference number.",
          error_code: "DATABASE_FINAL_UPDATE_FAILED",
          connection_id: connectionId,
          reference: requestId
        }, 500);
      }

      await writeConnectionLog(
        db, connectionId, "signup_connected",
        "WhatsApp account connected and subscribed successfully",
        requestId
      );

      return respond({
        success: true,
        message: "Your WhatsApp Business account has been connected successfully.",
        connection_id: connectionId,
        reference: requestId
      });

    } catch (error) {
      logDiagnostic(requestId, stage, error);
      return respond({
        success: false,
        error: "An unexpected problem occurred while connecting your WhatsApp account. Please try again. If the problem continues, contact support with the reference number.",
        error_code: "CONNECTION_PROCESS_FAILED",
        reference: requestId
      }, 500);
    }
  }
};