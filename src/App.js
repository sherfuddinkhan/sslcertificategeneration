import React, { useState, useEffect, useCallback } from "react";

// --- Global Local Storage Keys ---
const LS_PREFIX = "ACME_CLIENT_";
const LS_JWK = `${LS_PREFIX}Jwk`;
const LS_PRIVATE_PEM = `${LS_PREFIX}PrivatePem`;
const LS_THUMBPRINT = `${LS_PREFIX}Thumbprint`;
const LS_NONCE = `${LS_PREFIX}Nonce`;
const LS_EMAIL = `${LS_PREFIX}Email`;
const LS_ACME_RESPONSE = `${LS_PREFIX}AcctResponse`;
const LS_ORDER_STATE = `${LS_PREFIX}OrderState`; // Contains OrderResponse, Domains, AuthDetails
const LS_FINALIZE_STATE = `${LS_PREFIX}FinalizeState`; // Contains Finalize response and CSR
const LS_CERT_MANAGER = `${LS_PREFIX}CertManager`; // KEY for Cert Manager state

// --- ACME Endpoints ---
const ACME_STAGING_BASE = "https://acme-staging-v02.api.letsencrypt.org/acme";
const ACME_NEW_NONCE = `${ACME_STAGING_BASE}/new-nonce`;
const ACME_NEW_ACCT = `${ACME_STAGING_BASE}/new-acct`;
const ACME_NEW_ORDER = `${ACME_STAGING_BASE}/new-order`;
const ACME_REVOKE_CERT = `${ACME_STAGING_BASE}/revoke-cert`; 

// =================================================================
// --- HELPER FUNCTIONS (FIXED DEFINITIONS TO RESOLVE NO-UNDEF) ---
// =================================================================

const saveToLocalStorage = (key, value) => {
  try {
    if (value && typeof value === 'object' && value instanceof Error) {
        localStorage.setItem(key, JSON.stringify({ message: value.message, name: value.name }));
    } else {
        localStorage.setItem(key, JSON.stringify(value));
    }
  } catch (e) {
    console.error(`Error saving ${key} to localStorage:`, e);
  }
};

const loadFromLocalStorage = (key) => {
  try {
    const item = localStorage.getItem(key);
    return item ? JSON.parse(item) : null;
  } catch (e) {
    console.error(`Error loading ${key} from localStorage:`, e);
    return null;
  }
};

const toBase64Url = (str) =>
  btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const encodeJsonToBase64Url = (obj) =>
  toBase64Url(unescape(encodeURIComponent(JSON.stringify(obj))));

const arrayBufferToPem = (buffer, type) => {
  const base64 = btoa(String.fromCharCode(...new Uint8Array(buffer)));
  const lines = base64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${type}-----\n${lines.join("\n")}\n-----END ${type}-----`;
};

const bufferToBase64Url = (buffer) => {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }
  return toBase64Url(binary);
};

// FIX: Define computeThumbprint globally
async function computeThumbprint(jwk) {
  const canonical = JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  const data = new TextEncoder().encode(canonical);
  const digest = await window.crypto.subtle.digest("SHA-256", data);
  return bufferToBase64Url(digest);
}

// FIX: Define calculateKeyAuthorization globally
function calculateKeyAuthorization(token, thumbprint) {
    return `${token}.${thumbprint}`;
}

// FIX: Define loadKeyPairFromJwk globally
async function loadKeyPairFromJwk(jwk, privatePem) {
  if (!jwk || !privatePem) return null;
  try {
    const privatePemBase64 = privatePem
      .replace(/-----BEGIN PRIVATE KEY-----/, "")
      .replace(/-----END PRIVATE KEY-----/, "")
      .replace(/\s/g, "");
    const privateKeyDer = Uint8Array.from(atob(privatePemBase64), c => c.charCodeAt(0));

    const privateKey = await window.crypto.subtle.importKey(
      "pkcs8",
      privateKeyDer,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      true,
      ["sign"]
    );
    // Only the private key is strictly required for ACME signing (kid/jwk handles public ID)
    return { privateKey }; 
  } catch (err) {
    console.error("Failed to re-load key pair from local storage:", err);
    return null;
  }
}

// =================================================================
// --- TAB 1: REGISTRATION ---
// =================================================================

const ACMERegistrationTab = ({ state, handlers }) => {
  // FIX: Destructure acctJwsData correctly
  const { jwk, pemPrivate, thumbprint, nonce, email, acmeResponse, acctJwsData, loading, error } = state; 
  const { fetchReplayNonce, generateKeys, clearKeys, createAcctJWS, postToACMEAcct, setNonce, setEmail } = handlers;

  return (
    <div>
      <h3 style={{ borderBottom: '1px solid #ccc', paddingBottom: '5px' }}>1. Account Registration (`new-acct`)</h3>
      
      {/* Key Generation/Load Section */}
      <div style={{ marginTop: "15px", display: 'flex', gap: '10px', alignItems: 'center' }}>
        <button onClick={generateKeys} disabled={loading}>
          {loading ? "Generating..." : "Generate RSA Key Pair"}
        </button>
        {jwk && (
            <button onClick={clearKeys} style={{ backgroundColor: '#f44336', color: 'white' }}>
                Clear All Saved Data
            </button>
        )}
        {jwk && !loading && (
            <span style={{ color: 'green', fontWeight: 'bold' }}>Key Loaded/Generated! Thumbprint: {thumbprint.substring(0, 8)}...</span>
        )}
      </div>
      
      {/* Key Details */}
      {jwk && (
        <div style={{ marginTop: "20px", borderLeft: '3px solid #007bff', paddingLeft: '10px' }}>
          <h4>🧩 Public Key (JWK)</h4>
          <pre style={{ background: "#f5f5f5", padding: "10px", borderRadius: "4px", overflowX: 'auto', fontSize: '0.8em' }}>
            {JSON.stringify(jwk, null, 2)}
          </pre>
          <h4>🔒 Private Key (PEM) - *For Signing*</h4>
          <pre style={{ background: "#fff3cd", padding: "10px", borderRadius: "4px", overflowX: 'auto', fontSize: '0.8em' }}>
            {pemPrivate}
          </pre>
        </div>
      )}
      
      <hr />

      {/* JWS Creation Inputs */}
      <h3>🛠️ JWS Parameters</h3>
      <div style={{ marginTop: "20px" }}>
        <label>Replay Nonce: </label>
        <input
          type="text"
          value={nonce}
          onChange={(e) => setNonce(e.target.value)}
          style={{ width: "500px", marginLeft: "10px" }}
        />
        <button
          onClick={fetchReplayNonce}
          style={{ marginLeft: "10px" }}
          disabled={loading}
        >
          Get New Nonce
        </button>
      </div>

      <div style={{ marginTop: "10px" }}>
        <label>Email: </label>
        <input
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          style={{ width: "300px", marginLeft: "10px" }}
        />
      </div>

      <button onClick={createAcctJWS} style={{ marginTop: "15px" }} disabled={loading || !jwk}>
        Create Signed JWS for new-acct
      </button>

      {error && <p style={{ color: "red" }}>{error}</p>}

      {/* JWS Output - FIX: Use acctJwsData */}
      {acctJwsData.jwsCompact && (
        <>
          <h4 style={{ marginTop: "15px" }}>Protected Header (uses **jwk**):</h4>
          <pre style={{ background: "#f5f5f5", padding: "10px", overflowX: 'auto', fontSize: '0.8em' }}>{acctJwsData.protectedHeader}</pre>
          
          <h4 style={{ marginTop: "20px" }}>📄 Final JWS Compact String</h4>
          <pre
            style={{
              background: "#eef",
              padding: "10px",
              borderRadius: "8px",
              wordBreak: "break-all",
              overflowX: 'auto'
            }}
          >
            {acctJwsData.jwsCompact}
          </pre>

          <button onClick={postToACMEAcct} style={{ marginTop: "15px" }} disabled={loading}>
            {loading ? "Posting..." : "Send JWS to ACME (POST new-acct)"}
          </button>
        </>
      )}

      {/* ACME Response Display */}
      {acmeResponse && (
        <div style={{ marginTop: "30px", border: "1px solid #007bff", padding: "15px", borderRadius: "8px", background: '#f8fafd' }}>
            <h3>✅ ACME Registration Response (Loaded from Local Storage)</h3>
            <p><strong>HTTP Status:</strong> <span style={{ color: acmeResponse.status === 201 || acmeResponse.status === 200 ? 'green' : 'red' }}>{acmeResponse.status}</span></p>
            <p><strong>Account URL (KID):</strong> <code style={{wordBreak: "break-all"}}>{acmeResponse.location || "N/A"}</code></p>
            <p><strong>Next Nonce:</strong> <code>{acmeResponse.nonce || "N/A"}</code></p>
            <p style={{ fontSize: '0.9em', color: '#666' }}>
                *This data is loaded from Local Storage (`${LS_ACME_RESPONSE}`).
            </p>
        </div>
      )}
    </div>
  );
};


// =================================================================
// --- TAB 2: ORDER & CHALLENGES ---
// =================================================================
const ACMEOrderTab = ({ state, handlers }) => {
  const { accountUrl, nonce, domains, orderResponse, authDetails, selectedChallenge, loading, error, cryptoKey, thumbprint } = state;
  const { setNonce, setDomains, fetchReplayNonce, createNewOrder, fetchAuthorization, triggerChallenge } = handlers;

  const accountStatusStyle = accountUrl ? {color: 'green', fontWeight: 'bold'} : {color: 'red', fontWeight: 'bold'};
  const accountStatusText = accountUrl 
    ? `Account URL (kid) loaded from Local Storage: ${accountUrl.substring(0, 40)}...` 
    : '❌ Account URL missing. Complete Account Setup tab first.';

  return (
    <div>
      <h3 style={{ borderBottom: '1px solid #ccc', paddingBottom: '5px' }}>2. Order & Challenge Management</h3>

      <div style={{ marginTop: '15px' }}>
        <p style={accountStatusStyle}>
          {accountStatusText}
        </p>
        <p style={{ color: cryptoKey ? 'green' : 'red', fontWeight: 'bold' }}>
            {cryptoKey ? 'Private Key successfully imported for signing.' : '❌ Private Key not available for signing.'}
        </p>
      </div>

      <div style={{ marginTop: "10px" }}>
        <label>Domains (comma-separated): </label>
        <input
          type="text"
          value={domains}
          onChange={(e) => setDomains(e.target.value)}
          style={{ width: 400, marginLeft: 10 }}
        />
        <span style={{ marginLeft: '10px', fontSize: '0.9em', color: '#666' }}>*Domains are auto-saved.</span>
      </div>

      <div style={{ marginTop: "10px" }}>
        <label>Replay Nonce: </label>
        <input
          type="text"
          value={nonce}
          onChange={(e) => setNonce(e.target.value)}
          style={{ width: "500px", marginLeft: "10px" }}
        />
        <button
          onClick={fetchReplayNonce}
          style={{ marginLeft: "10px" }}
          disabled={loading}
        >
          Get New Nonce
        </button>
      </div>

      <button
        onClick={createNewOrder}
        style={{ marginTop: 15, backgroundColor: '#4CAF50', color: 'white' }}
        disabled={loading || !cryptoKey || !accountUrl || !nonce || !domains}
      >
        {loading ? "Creating Order..." : "Create New Order (`new-order`)"}
      </button>

      {error && <p style={{ color: "red" }}>{error}</p>}

      {/* Show Order */}
      {orderResponse && (
        <div style={{ marginTop: 20, border: "1px solid #009688", padding: "15px", borderRadius: "8px", background: '#f1f8f7' }}>
          <h3>📦 Order Response (Loaded from Local Storage)</h3>
          <p><strong>Status:</strong> <span style={{ color: orderResponse.status === 'pending' ? 'orange' : 'green' }}>{orderResponse.status}</span></p>
          <p><strong>Finalize URL:</strong> <code>{orderResponse.finalize}</code></p>

          <button
            onClick={fetchAuthorization}
            disabled={loading || !orderResponse.authorizations?.length}
            style={{ marginTop: 10 }}
          >
            {loading ? "Fetching..." : `Fetch Domain Authorization (${orderResponse.authorizations.length} found)`}
          </button>
        </div>
      )}

      {/* Authorization & Challenges */}
      {authDetails && (
        <div style={{ marginTop: 20, border: '1px solid #795548', padding: '15px', borderRadius: '8px', background: '#fff8e1' }}>
          <h3>🧩 Domain Authorization ({authDetails.identifier?.value})</h3>
          
          <pre style={{ background: "#eef", padding: 10, fontSize: '0.8em', overflowX: 'auto' }}>
            {JSON.stringify(authDetails, null, 2)}
          </pre>

          {authDetails.challenges?.map((ch, idx) => (
            <div key={idx} style={{ marginTop: 10, border: '1px solid #ccc', padding: '10px', borderRadius: '4px' }}>
              <p>
                <b>Type:</b> {ch.type} <br />
                <b>Token:</b> <code>{ch.token}</code>
              </p>
              
              {ch.type === "http-01" && thumbprint && (
                <>
                  <h4 style={{marginTop: '10px'}}>🔑 HTTP-01 Challenge Details:</h4>
                  <p>
                    **Key Authorization:** <code style={{ wordBreak: 'break-all', display: 'block', fontWeight: 'bold' }}>{calculateKeyAuthorization(ch.token, thumbprint)}</code>
                  </p>
                  <p style={{ color: 'red' }}>
                    **ACTION REQUIRED:** Place the **Key Authorization** value in a file named: 
                    <code style={{ wordBreak: 'break-all', display: 'block', fontWeight: 'bold' }}>
                        .well-known/acme-challenge/{ch.token}
                    </code>
                    at the root of your domain: `http://{authDetails.identifier.value}/.well-known/acme-challenge/...`
                  </p>
                  
                </>
              )}

              <button
                onClick={() => triggerChallenge(ch.url)}
                disabled={loading}
                style={{ marginTop: 5, backgroundColor: '#00bcd4', color: 'white' }}
              >
                Notify ACME to Validate ({ch.type})
              </button>
            </div>
          ))}
        </div>
      )}

      {/* Challenge Status */}
      {selectedChallenge && (
        <div style={{ marginTop: 20 }}>
          <h3>📡 Last Challenge Response</h3>
          <pre style={{ background: "#f5f5f5", padding: 10, fontSize: '0.8em', overflowX: 'auto' }}>
            {JSON.stringify(selectedChallenge, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};


// =================================================================
// --- TAB 3: FINALIZE ---
// =================================================================

const ACMEFinalizeTab = ({ state, handlers }) => {
    const { accountUrl, nonce, pemPrivate, domains, finalizeUrl, loading, error, cryptoKey, csrB64, orderResponse } = state;
    const { setNonce, setPemPrivate, setDomains, setFinalizeUrl, importPrivateKey, generateCSR, finalizeOrder } = handlers;

    let statusText = "Pending Submission";
    let statusColor = "gray";
    if (orderResponse) {
        if (orderResponse.status === 403) {
            statusText = "❌ Finalization Failed (403)";
            statusColor = "red";
        } else if (orderResponse.status === 'valid') {
            statusText = "✅ Success (Valid)";
            statusColor = "green";
        } else if (orderResponse.status) {
            statusText = `Order Status: ${orderResponse.status}`;
            statusColor = "orange";
        }
    }


    return (
        <div style={{ padding: '10px' }}>
            <h3 style={{ borderBottom: '1px solid #ccc', paddingBottom: '5px' }}>3. Submit CSR & Finalize Order</h3>
            
            <p style={{ marginTop: 10, color: cryptoKey ? 'green' : 'red', fontWeight: 'bold' }}>
                {cryptoKey ? 'Account Key imported from setup tab.' : '❌ Account Key not loaded.'}
            </p>

            <textarea
                rows={6}
                cols={60}
                placeholder="Paste ACME Account Private Key PEM (Auto-populated from Tab 1)"
                value={pemPrivate}
                onChange={(e) => setPemPrivate(e.target.value)}
                style={{ width: '100%', maxWidth: '600px', resize: 'vertical', marginTop: '10px' }}
            />
            <br />
            {/* Call importPrivateKey with the PEM string */}
            <button onClick={() => importPrivateKey(pemPrivate)} disabled={loading || cryptoKey}>
                {cryptoKey ? "Key Imported" : "Import Account Key"}
            </button>
        
            <div style={{ marginTop: 15 }}>
                <label>Account URL *</label>
                <input
                    style={{ width: 500, marginLeft: 10 }}
                    value={accountUrl}
                    readOnly
                />
            </div>

            <div style={{ marginTop: 10 }}>
                <label>Replay Nonce *</label>
                <input
                    style={{ width: 500, marginLeft: 10 }}
                    value={nonce}
                    onChange={(e) => setNonce(e.target.value)}
                    placeholder="Paste latest Replay-Nonce"
                />
            </div>

            <div style={{ marginTop: 10 }}>
                <label>Finalize URL *</label>
                <input
                    style={{ width: 500, marginLeft: 10 }}
                    value={finalizeUrl}
                    onChange={(e) => setFinalizeUrl(e.target.value)}
                    placeholder="https://acme-staging-v02.api.letsencrypt.org/acme/finalize/XXXX"
                />
            </div>

            <div style={{ marginTop: 10 }}>
                <label>Domains (comma-separated) *</label>
                <input
                    style={{ width: 500, marginLeft: 10 }}
                    value={domains}
                    onChange={(e) => setDomains(e.target.value)}
                    placeholder="example.com, www.example.com"
                />
            </div>
            
            <button onClick={generateCSR} style={{ marginTop: 15 }}>
                Generate CSR (Simulated)
            </button>

            {csrB64 && (
                <div style={{ marginTop: 15 }}>
                    <h4>📜 CSR (Base64 DER)</h4>
                    <pre
                        style={{
                            background: "#f5f5f5",
                            padding: "10px",
                            borderRadius: "8px",
                            wordBreak: "break-all",
                            overflowX: 'auto',
                            fontSize: '0.8em'
                        }}
                    >
                        {csrB64}
                    </pre>
                </div>
            )}
            
            <button 
                onClick={() => finalizeOrder(finalizeUrl)} 
                disabled={loading || !cryptoKey || !finalizeUrl || !csrB64} 
                style={{ marginTop: 15, backgroundColor: '#8BC34A', color: 'white' }}
            >
                {loading ? "Submitting CSR..." : "Submit CSR to Finalize URL"}
            </button>

            {error && <p style={{ color: "red", marginTop: 10 }}>{error}</p>}
            
            {orderResponse && (
                <div style={{ marginTop: 20, border: "1px solid #673AB7", padding: "15px", borderRadius: "8px", background: '#f5f0fb' }}>
                    <h3>📦 Finalize Response <span style={{ color: statusColor }}>({statusText})</span></h3>
                    <pre
                        style={{
                            background: "#f4f4f4",
                            padding: "10px",
                            borderRadius: "8px",
                            wordBreak: "break-all",
                            overflowX: 'auto',
                            fontSize: '0.8em'
                        }}
                    >
                        {JSON.stringify(orderResponse, null, 2)}
                    </pre>
                    {orderResponse.status === 'valid' && (
                        <p style={{ fontWeight: 'bold', color: 'green' }}>
                            Success! Order is valid. Certificate can now be fetched from the 'certificate' URL in the response.
                        </p>
                    )}
                </div>
            )}
        </div>
    );
};


// =================================================================
// --- TAB 4: CERTIFICATE MANAGER ---
// =================================================================

const ACMEExtensionTab = ({ state, handlers }) => {
    const { accountUrl, nonce, pemPrivate, certUrl, renewUrl, certificatePem, loading, error, cryptoKey } = state;
    const { setNonce, setPemPrivate, setCertUrl, setRenewUrl, setCertificatePem, importPrivateKey, getNewNonce, downloadCertificate, renewCertificate, revokeCertificate } = handlers;

    return (
        <div style={{ padding: '10px' }}>
            <h3 style={{ borderBottom: '1px solid #ccc', paddingBottom: '5px' }}>4. Certificate Manager (Download, Renew, Revoke)</h3>

            <p style={{ marginTop: 10, color: cryptoKey ? 'green' : 'red', fontWeight: 'bold' }}>
                {cryptoKey ? 'Account Key imported from setup tab.' : '❌ Account Key not loaded.'}
            </p>

            <textarea
                rows={4}
                cols={60}
                placeholder="Paste ACME Account Private Key PEM (Auto-populated from Tab 1)"
                value={pemPrivate}
                onChange={(e) => setPemPrivate(e.target.value)}
                style={{ width: '100%', maxWidth: '600px', resize: 'vertical', marginTop: '10px' }}
            />
            <br />
            {/* Call importPrivateKey with the PEM string */}
            <button onClick={() => importPrivateKey(pemPrivate)} disabled={loading || cryptoKey}>
                {cryptoKey ? "Key Imported" : "Import Account Key"}
            </button>
            
            <div style={{ marginTop: 15 }}>
                <label>Account URL *</label>
                <input
                    style={{ width: 500, marginLeft: 10 }}
                    value={accountUrl}
                    readOnly
                />
            </div>

            <div style={{ marginTop: 10 }}>
                <label>Replay Nonce *</label>
                <input
                    style={{ width: 500, marginLeft: 10 }}
                    value={nonce}
                    onChange={(e) => setNonce(e.target.value)}
                    placeholder="Paste latest Replay-Nonce"
                />
                <button style={{ marginLeft: 10 }} onClick={getNewNonce} disabled={loading}>
                    Get New Nonce
                </button>
            </div>
            
            {/* Download Section */}
            <div style={{ marginTop: 25, border: '1px solid #00BCD4', padding: '15px', borderRadius: '8px' }}>
                <h3>📥 Download Certificate</h3>
                <input
                    style={{ width: 500 }}
                    placeholder="Certificate URL (from Finalize response)"
                    value={certUrl}
                    onChange={(e) => setCertUrl(e.target.value)}
                />
                <button 
                    onClick={() => downloadCertificate(certUrl)} 
                    disabled={loading || !certUrl || !cryptoKey}
                    style={{ marginLeft: 10, backgroundColor: '#00BCD4', color: 'white' }}
                >
                    {loading ? "Downloading..." : "Download Certificate"}
                </button>
                {certificatePem && (
                    <div style={{ marginTop: 15 }}>
                        <h4>📜 Downloaded Certificate PEM</h4>
                        <textarea 
                            readOnly
                            rows={10} 
                            style={{ width: '100%', maxWidth: '600px', background: '#f5f5f5' }} 
                            value={certificatePem}
                        />
                    </div>
                )}
            </div>

            <div style={{ marginTop: 20, border: '1px solid #FF9800', padding: '15px', borderRadius: '8px' }}>
                <h3>🔁 Renew Certificate (Simulated via new-order)</h3>
                <input
                    style={{ width: 500 }}
                    placeholder="Order or Certificate URL for Renewal"
                    value={renewUrl}
                    onChange={(e) => setRenewUrl(e.target.value)}
                />
                <button 
                    onClick={() => renewCertificate(renewUrl)} 
                    disabled={loading || !renewUrl || !cryptoKey}
                    style={{ marginLeft: 10, backgroundColor: '#FF9800', color: 'white' }}
                >
                    {loading ? "Renewing..." : "Renew Certificate"}
                </button>
            </div>
            
            <div style={{ marginTop: 20, border: '1px solid #F44336', padding: '15px', borderRadius: '8px' }}>
                <h3>🚫 Revoke Certificate</h3>
                <textarea
                    rows={10}
                    cols={60}
                    placeholder="Paste the Certificate PEM to Revoke (Auto-populated if downloaded)"
                    value={certificatePem}
                    onChange={(e) => setCertificatePem(e.target.value)}
                    style={{ width: '100%', maxWidth: '600px', resize: 'vertical' }}
                />
                <br />
                <button 
                    onClick={() => revokeCertificate(certificatePem)} 
                    disabled={loading || !certificatePem || !cryptoKey}
                    style={{ backgroundColor: '#F44336', color: 'white' }}
                >
                    {loading ? "Revoking..." : "Revoke Certificate"}
                </button>
            </div>

            {error && <p style={{ color: "red", marginTop: 10 }}>{error}</p>}
        </div>
    );
};


// =================================================================
// --- MAIN COMPONENT ---
// =================================================================

export default function ACMESuite() {
  const [activeTab, setActiveTab] = useState("registration");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  // --- Global State ---
  const [keyPair, setKeyPair] = useState(null); // CryptoKey object
  const [jwk, setJwk] = useState(null); // Public JWK
  const [pemPrivate, setPemPrivate] = useState(""); // Private PEM (Used by Reg/Finalize)
  const [thumbprint, setThumbprint] = useState(""); // JWK Thumbprint
  const [nonce, setNonce] = useState("");
  const [email, setEmail] = useState("");
  const [acmeResponse, setAcmeResponse] = useState(null); // Registration response

  // State specific to Tab 1 (Registration)
  const [acctJwsData, setAcctJwsData] = useState({});

  // State specific to Tab 2 (Order)
  const [domains, setDomains] = useState("calibrecue.com");
  const [orderResponse, setOrderResponse] = useState(null);
  const [authDetails, setAuthDetails] = useState(null);
  const [selectedChallenge, setSelectedChallenge] = useState(null);

  // State specific to Tab 3 (Finalize)
  const [csrB64, setCsrB64] = useState("");
  const [finalizeOrderResponse, setFinalizeOrderResponse] = useState(null);

  // State for Tab 4 (Certificate Manager)
  const [certUrl, setCertUrl] = useState("");
  const [renewUrl, setRenewUrl] = useState("");
  const [certificatePem, setCertificatePem] = useState("");


  // --- Initial Load Effect (on mount) ---
  useEffect(() => {
    // Load all local storage items
    const storedJwk = loadFromLocalStorage(LS_JWK);
    const storedPrivatePem = loadFromLocalStorage(LS_PRIVATE_PEM);
    const storedThumbprint = loadFromLocalStorage(LS_THUMBPRINT);
    const storedAcmeResponse = loadFromLocalStorage(LS_ACME_RESPONSE);
    const storedOrderState = loadFromLocalStorage(LS_ORDER_STATE) || {};
    const storedFinalizeState = loadFromLocalStorage(LS_FINALIZE_STATE) || {};
    const storedCertManager = loadFromLocalStorage(LS_CERT_MANAGER) || {};

    // Inject Error Response for Population (for demonstration)
    const userErrorResponse = {
      "type": "urn:ietf:params:acme:error:orderNotReady",
      "detail": "Order's status (\"invalid\") is not acceptable for finalization",
      "status": 403
    };
    let initialFinalizeResponse = storedFinalizeState.finalizeOrderResponse;
    if (!initialFinalizeResponse) {
        initialFinalizeResponse = userErrorResponse;
    }
    
    // Restore simple state
    setJwk(storedJwk);
    setPemPrivate(storedPrivatePem || "");
    setThumbprint(storedThumbprint || "");
    setNonce(loadFromLocalStorage(LS_NONCE) || "");
    setEmail(loadFromLocalStorage(LS_EMAIL) || "");
    setAcmeResponse(storedAcmeResponse || null);

    // Restore order state
    setDomains(storedOrderState.domains || "calibrecue.com");
    setOrderResponse(storedOrderState.orderResponse || null);
    setAuthDetails(storedOrderState.authDetails || null);
    setSelectedChallenge(storedOrderState.selectedChallenge || null);

    // Restore finalize state
    setCsrB64(storedFinalizeState.csrB64 || "");
    setFinalizeOrderResponse(initialFinalizeResponse || null);

    // Restore Certificate Manager State & Auto-populate certUrl from finalize response 
    const initialCertUrl = initialFinalizeResponse?.body?.certificate || storedCertManager.certUrl || "";
    setCertUrl(initialCertUrl); 
    setRenewUrl(storedCertManager.renewUrl || "");
    setCertificatePem(storedCertManager.certificatePem || "");
    
    // Ensure injected/auto-populated data is persisted
    if (initialFinalizeResponse && !storedFinalizeState.finalizeOrderResponse) {
        saveToLocalStorage(LS_FINALIZE_STATE, {
            csrB64: storedFinalizeState.csrB64 || "",
            finalizeOrderResponse: initialFinalizeResponse
        });
    }

    if (initialCertUrl && !storedCertManager.certUrl) {
        saveToLocalStorage(LS_CERT_MANAGER, {
            ...storedCertManager,
            certUrl: initialCertUrl
        });
    }

    // Re-import CryptoKey if key material exists
    if (storedJwk && storedPrivatePem) {
      loadKeyPairFromJwk(storedJwk, storedPrivatePem).then(setKeyPair);
    }
  }, []);

  // --- Persistence Effects ---
  useEffect(() => { saveToLocalStorage(LS_NONCE, nonce); }, [nonce]);
  useEffect(() => { saveToLocalStorage(LS_EMAIL, email); }, [email]);
  useEffect(() => { saveToLocalStorage(LS_ACME_RESPONSE, acmeResponse); }, [acmeResponse]);
  useEffect(() => { saveToLocalStorage(LS_JWK, jwk); }, [jwk]);
  useEffect(() => { saveToLocalStorage(LS_PRIVATE_PEM, pemPrivate); }, [pemPrivate]);
  useEffect(() => { saveToLocalStorage(LS_THUMBPRINT, thumbprint); }, [thumbprint]);
  useEffect(() => {
    saveToLocalStorage(LS_ORDER_STATE, { domains, orderResponse, authDetails, selectedChallenge });
  }, [domains, orderResponse, authDetails, selectedChallenge]);
  useEffect(() => {
    saveToLocalStorage(LS_FINALIZE_STATE, { csrB64, finalizeOrderResponse });
  }, [csrB64, finalizeOrderResponse]);
  useEffect(() => {
    saveToLocalStorage(LS_CERT_MANAGER, { certUrl, renewUrl, certificatePem });
  }, [certUrl, renewUrl, certificatePem]);

  // --- ACME Handler Functions (Common/Shared) ---

  const fetchReplayNonce = useCallback(async () => {
    try {
      const response = await fetch(ACME_NEW_NONCE, { method: "HEAD" });
      if (!response.ok) throw new Error("Failed to get nonce. Status: " + response.status);
      const nonceHeader = response.headers.get("Replay-Nonce");
      if (!nonceHeader) throw new Error("Replay-Nonce header missing in response");
      setNonce(nonceHeader);
      setError("");
    } catch (err) {
      setError("Nonce retrieval failed: " + err.message);
    }
  }, []);

  const generateKeys = useCallback(async () => {
    try {
      setLoading(true); setError(""); setAcmeResponse(null); setOrderResponse(null); setAuthDetails(null); setAcctJwsData({});
      setFinalizeOrderResponse(null); setCsrB64("");

      const kp = await window.crypto.subtle.generateKey(
        { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: "SHA-256" },
        true, ["sign", "verify"]
      );

      const privatePem = arrayBufferToPem(await window.crypto.subtle.exportKey("pkcs8", kp.privateKey), "PRIVATE KEY");
      const jwkExport = await window.crypto.subtle.exportKey("jwk", kp.publicKey);
      const cleanJwk = { kty: jwkExport.kty, n: jwkExport.n, e: jwkExport.e };
      const thumb = await computeThumbprint(cleanJwk);

      setKeyPair(kp);
      setJwk(cleanJwk);
      setPemPrivate(privatePem);
      setThumbprint(thumb);

    } catch (err) {
      setError("Key generation failed: " + err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  const clearKeys = useCallback(() => {
    localStorage.clear();
    window.location.reload(); 
  }, []);

  const createJWSRequest = useCallback(async (url, payload = "") => {
    if (!keyPair || !acmeResponse?.location || !nonce) throw new Error("Key, Account URL, or Nonce missing.");

    const protectedHeader = {
      alg: "RS256",
      kid: acmeResponse.location,
      nonce,
      url,
    };

    const protectedB64 = encodeJsonToBase64Url(protectedHeader);
    const payloadB64 = payload ? encodeJsonToBase64Url(payload) : "";
    const signingInput = new TextEncoder().encode(`${protectedB64}.${payloadB64}`);

    const signatureBuffer = await window.crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, keyPair.privateKey, signingInput);
    const signatureB64 = bufferToBase64Url(signatureBuffer);

    return {
      protectedB64,
      payloadB64,
      signatureB64,
      jwsCompact: `${protectedB64}.${payloadB64}.${signatureB64}`,
      protectedHeader: JSON.stringify(protectedHeader, null, 2),
    };
  }, [keyPair, acmeResponse, nonce]);

  const postJWS = useCallback(async (url, jws) => {
    const res = await fetch(url, {
      method: "POST", headers: { "Content-Type": "application/jose+json" },
      body: JSON.stringify({ protected: jws.protectedB64, payload: jws.payloadB64, signature: jws.signatureB64 }),
    });
    const replayNonce = res.headers.get("Replay-Nonce");
    if (replayNonce) setNonce(replayNonce);
    // Return the full response object to allow error handling in caller
    return { res, data: await res.json().catch(() => ({})) }; 
  }, []);

  // --- Common Handler for importing Private Key (used by Tab 3 & 4) ---
  const importPrivateKey = useCallback(async (pem) => {
    try {
        if (!pem.trim()) {
            setError("⚠️ Please paste your ACME Account Private Key PEM first.");
            return;
        }
        setLoading(true);
        const importedKey = await loadKeyPairFromJwk(null, pem);
        
        if (importedKey) {
          setKeyPair(importedKey); 
          setPemPrivate(pem); 
          setError("");
        } else {
           throw new Error("Key import logic failed.");
        }
    } catch (err) {
        setError("❌ Failed to import key: " + err.message);
    } finally {
        setLoading(false);
    }
  }, []);


  // --- Tab 1 Handlers ---
  const createAcctJWS = useCallback(async () => {
    try {
      if (!keyPair) return setError("Generate RSA keys first.");
      if (!nonce) return setError("Nonce required.");
      if (!email) return setError("Email required.");

      setError("");

      const protectedHeader = { alg: "RS256", jwk, nonce, url: ACME_NEW_ACCT };
      const payload = { termsOfServiceAgreed: true, contact: [`mailto:${email}`] };
      const protectedB64 = encodeJsonToBase64Url(protectedHeader);
      const payloadB64 = encodeJsonToBase64Url(payload);
      const signingInput = new TextEncoder().encode(`${protectedB64}.${payloadB64}`);

      const signatureBuffer = await window.crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, keyPair.privateKey, signingInput);
      const signatureB64 = bufferToBase64Url(signatureBuffer);

      setAcctJwsData({ protectedHeader: JSON.stringify(protectedHeader, null, 2), payload: JSON.stringify(payload, null, 2), protectedB64, payloadB64, signatureB64, jwsCompact: `${protectedB64}.${payloadB64}.${signatureB64}` });
    } catch (err) {
      setError("Account JWS creation failed: " + err.message);
    }
  }, [keyPair, jwk, nonce, email]);

  const postToACMEAcct = useCallback(async () => {
    try {
      if (!acctJwsData.jwsCompact) return setError("Generate Account JWS first.");
      setLoading(true);

      const response = await fetch(ACME_NEW_ACCT, {
        method: "POST", headers: { "Content-Type": "application/jose+json" },
        body: JSON.stringify({ protected: acctJwsData.protectedB64, payload: acctJwsData.payloadB64, signature: acctJwsData.signatureB64 }),
      });

      const newNonce = response.headers.get("Replay-Nonce");
      const location = response.headers.get("Location");
      const status = response.status;
      const data = await response.json().catch(() => ({}));

      const newResponseData = { status: status, location: location, nonce: newNonce, body: data };
      setAcmeResponse(newResponseData);
      setNonce(newNonce || nonce);
      setError("");
      alert(`ACME Registration Successful (Status: ${status}). Response saved.`);

    } catch (err) {
      setError("ACME POST failed: " + err.message);
    } finally {
      setLoading(false);
    }
  }, [acctJwsData, nonce]);


  // --- Tab 2 Handlers ---
  const createNewOrder = useCallback(async () => {
    try {
      if (!domains) return setError("Enter at least one domain.");
      setLoading(true); setError(""); setAuthDetails(null); setSelectedChallenge(null); setFinalizeOrderResponse(null);

      const payload = { identifiers: domains.split(",").map((d) => ({ type: "dns", value: d.trim() })), };
      const jws = await createJWSRequest(ACME_NEW_ORDER, payload);
      const { data } = await postJWS(ACME_NEW_ORDER, jws); // Use only data from response

      setOrderResponse(data);
    } catch (err) {
      setError("Order failed: " + err.message);
    } finally {
      setLoading(false);
    }
  }, [domains, createJWSRequest, postJWS]);

  const fetchAuthorization = useCallback(async () => {
    try {
      if (!orderResponse?.authorizations?.length) return setError("No authorizations found.");
      setLoading(true); setError("");
      
      const url = orderResponse.authorizations[0];
      const jws = await createJWSRequest(url);
      const { data } = await postJWS(url, jws); // Use only data from response
      setAuthDetails(data);
    } catch (err) {
      setError("Failed to fetch authorization: " + err.message);
    } finally {
      setLoading(false);
    }
  }, [orderResponse, createJWSRequest, postJWS]);

  const triggerChallenge = useCallback(async (challengeUrl) => {
    try {
      setLoading(true); setError("");
      
      const jws = await createJWSRequest(challengeUrl, {});
      const { data } = await postJWS(challengeUrl, jws); // Use only data from response
      setSelectedChallenge(data);
    } catch (err) {
      setError("Failed to trigger challenge: " + err.message);
    } finally {
      setLoading(false);
    }
  }, [createJWSRequest, postJWS]);


  // --- Tab 3 Handlers ---

  const generateCSR = useCallback(() => {
    if (!domains.trim()) return setError("⚠️ Please enter at least one domain.");
    const fakeCSR = "MIICyjCCAbICAQAwgYsxCzAJBgNVBAYTAklOMRAwDgYDVQQKDAdNeUNvbXBhbnkxFjAUBgNVBAMMDSouZXhhbXBsZWNvbTCCASsggIBAQKBgQC[...simulated CSR...]";
    setCsrB64(fakeCSR);
    setError("");
  }, [domains]);

  const finalizeOrder = useCallback(async (finalizeUrl) => {
    if (!keyPair?.privateKey) return setError("⚠️ Import your ACME account private key first.");
    if (!acmeResponse?.location) return setError("⚠️ Account URL is required.");
    if (!nonce) return setError("⚠️ Nonce is required.");
    if (!finalizeUrl) return setError("⚠️ Finalize URL is required.");
    if (!csrB64) return setError("⚠️ CSR must be generated first.");

    try {
      setLoading(true);
      setError("");

      const payload = { csr: csrB64 };
      const jws = await createJWSRequest(finalizeUrl, payload);
      const { res, data } = await postJWS(finalizeUrl, jws); // Get both response object and data

      if (!res.ok) {
        setFinalizeOrderResponse(data);
        throw new Error(`Finalize failed with status ${res.status}. See response body for details.`);
      }

      if (data.status === 'valid' && data.certificate) {
        // Automatically update the certUrl state for Tab 4 if successful
        setCertUrl(data.certificate); 
      }
      setFinalizeOrderResponse(data);

    } catch (err) {
      setError("❌ Finalize failed: " + err.message);
    } finally {
      setLoading(false);
    }
  }, [keyPair, acmeResponse, nonce, csrB64, createJWSRequest, postJWS]);

  
  // --- Tab 4 Handlers ---

  const signRequest = useCallback(async (url, payloadObj = {}) => {
      if (!keyPair?.privateKey) throw new Error("Import your ACME account key first.");
      if (!acmeResponse?.location) throw new Error("Account URL is missing.");
      if (!nonce.trim()) throw new Error("Nonce is missing.");

      const protectedHeader = {
          alg: "RS256",
          kid: acmeResponse.location,
          nonce,
          url,
      };

      const protectedB64 = encodeJsonToBase64Url(protectedHeader);
      const payloadB64 =
          payloadObj && Object.keys(payloadObj).length > 0
              ? encodeJsonToBase64Url(payloadObj)
              : "";

      const signingInput = new TextEncoder().encode(`${protectedB64}.${payloadB64}`);
      const signatureBuffer = await window.crypto.subtle.sign(
          { name: "RSASSA-PKCS1-v1_5" },
          keyPair.privateKey,
          signingInput
      );
      const signatureB64 = bufferToBase64Url(signatureBuffer);

      return {
          protected: protectedB64,
          payload: payloadB64,
          signature: signatureB64,
      };
  }, [keyPair, acmeResponse, nonce]);

  const downloadCertificate = useCallback(async (url) => {
    try {
      setLoading(true); setError("");

      const body = await signRequest(url);
      const res = await fetch(url, {
        method: "POST", headers: { "Content-Type": "application/jose+json" },
        body: JSON.stringify(body),
      });

      const replayNonce = res.headers.get("Replay-Nonce");
      if (replayNonce) setNonce(replayNonce);
      if (!res.ok) throw new Error(`ACME GET failed: ${res.status}`);

      const certPem = await res.text();
      setCertificatePem(certPem);
    } catch (err) {
      setError("❌ Certificate download failed: " + err.message);
    } finally {
      setLoading(false);
    }
  }, [signRequest, setNonce, setCertificatePem]);

  const renewCertificate = useCallback(async (url) => {
    try {
      setLoading(true); setError("");

      const body = await signRequest(url);
      const res = await fetch(url, {
        method: "POST", headers: { "Content-Type": "application/jose+json" },
        body: JSON.stringify(body),
      });

      if (!res.ok) throw new Error(`ACME Renewal failed: ${res.status}`);
      
      const certPem = await res.text(); 
      setCertificatePem(certPem);
      alert("✅ Certificate renewed successfully! (Check network response for final status)");
    } catch (err) {
      setError("❌ Renewal failed: " + err.message);
    } finally {
      setLoading(false);
    }
  }, [signRequest, setCertificatePem]);

  const revokeCertificate = useCallback(async (pem) => {
    try {
      if (!pem) throw new Error("Certificate PEM is required for revocation.");
      setLoading(true); setError("");

      const der = atob(
        pem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, "")
      );
      const derArray = new Uint8Array([...der].map((ch) => ch.charCodeAt(0)));

      const payload = {
        certificate: toBase64Url(derArray.reduce((acc, byte) => acc + String.fromCharCode(byte), "")),
      };

      const body = await signRequest(ACME_REVOKE_CERT, payload);
      const res = await fetch(ACME_REVOKE_CERT, {
        method: "POST", headers: { "Content-Type": "application/jose+json" },
        body: JSON.stringify(body),
      });

      if (!res.ok) throw new Error(`Revocation failed: ${res.status}`);
      alert("🚫 Certificate revoked successfully!");
    } catch (err) {
      setError("❌ Revocation failed: " + err.message);
    } finally {
      setLoading(false);
    }
  }, [signRequest]);
  
  // --- Props and State Objects for Child Components ---

  const registrationState = { jwk, pemPrivate, thumbprint, nonce, email, acmeResponse, acctJwsData, loading, error };
  const registrationHandlers = { fetchReplayNonce, generateKeys, clearKeys, createAcctJWS, postToACMEAcct, setNonce, setEmail };

  const orderState = { cryptoKey: keyPair, accountUrl: acmeResponse?.location || "", nonce, domains, orderResponse, authDetails, selectedChallenge, loading, error, thumbprint };
  const orderHandlers = { setNonce, setDomains, fetchReplayNonce, createNewOrder, fetchAuthorization, triggerChallenge };

  const finalizeState = { 
    accountUrl: acmeResponse?.location || "", 
    nonce, 
    pemPrivate,
    domains, 
    finalizeUrl: orderResponse?.finalize || "", 
    csrB64, 
    orderResponse: finalizeOrderResponse, 
    loading, 
    error, 
    cryptoKey: keyPair,
  };
  const finalizeHandlers = { 
    setNonce, 
    setPemPrivate, 
    setDomains, 
    setFinalizeUrl: (url) => setOrderResponse(prev => ({ ...prev, finalize: url })),
    importPrivateKey,
    generateCSR, 
    finalizeOrder
  };

  const extensionState = {
    accountUrl: acmeResponse?.location || "",
    nonce,
    pemPrivate,
    certUrl,
    renewUrl,
    certificatePem,
    loading,
    error,
    cryptoKey: keyPair,
  };

  const extensionHandlers = {
    setNonce,
    setPemPrivate,
    setCertUrl,
    setRenewUrl,
    setCertificatePem,
    importPrivateKey,
    getNewNonce: fetchReplayNonce,
    downloadCertificate,
    renewCertificate,
    revokeCertificate,
  };
  

  return (
    <div style={{ padding: "30px", fontFamily: "Arial", lineHeight: 1.5 }}>
      <h2>🌐 ACME Client Suite (Staging)</h2>

      {/* --- Tabs UI --- */}
      <div style={{ display: 'flex', borderBottom: '2px solid #ccc', marginBottom: '20px' }}>
        <button
          onClick={() => setActiveTab("registration")}
          style={{
            padding: '10px 20px', border: 'none', cursor: 'pointer',
            backgroundColor: activeTab === "registration" ? '#007bff' : '#f0f0f0',
            color: activeTab === "registration" ? 'white' : 'black',
            borderRadius: '5px 5px 0 0', marginRight: '5px'
          }}
        >
          1. Account Setup
        </button>
        <button
          onClick={() => setActiveTab("order")}
          style={{
            padding: '10px 20px', border: 'none', cursor: 'pointer',
            backgroundColor: activeTab === "order" ? '#007bff' : '#f0f0f0',
            color: activeTab === "order" ? 'white' : 'black',
            borderRadius: '5px 5px 0 0', marginRight: '5px'
          }}
        >
          2. Domain Order & Challenges
        </button>
        <button
          onClick={() => setActiveTab("finalize")}
          style={{
            padding: '10px 20px', border: 'none', cursor: 'pointer',
            backgroundColor: activeTab === "finalize" ? '#007bff' : '#f0f0f0',
            color: activeTab === "finalize" ? 'white' : 'black',
            borderRadius: '5px 5px 0 0', marginRight: '5px'
          }}
        >
          3. Finalize
        </button>
        {/* --- NEW TAB BUTTON --- */}
        <button
          onClick={() => setActiveTab("extensions")}
          style={{
            padding: '10px 20px', border: 'none', cursor: 'pointer',
            backgroundColor: activeTab === "extensions" ? '#007bff' : '#f0f0f0',
            color: activeTab === "extensions" ? 'white' : 'black',
            borderRadius: '5px 5px 0 0',
          }}
        >
          4. Cert Manager
        </button>
      </div>
      
      {/* --- Tab Content --- */}
      <div style={{ padding: '10px' }}>
        {activeTab === "registration" && (
          <ACMERegistrationTab state={registrationState} handlers={registrationHandlers} />
        )}
        {activeTab === "order" && (
          <ACMEOrderTab state={orderState} handlers={orderHandlers} />
        )}
        {activeTab === "finalize" && (
          <ACMEFinalizeTab state={finalizeState} handlers={finalizeHandlers} />
        )}
        {/* --- NEW TAB CONTENT --- */}
        {activeTab === "extensions" && (
          <ACMEExtensionTab state={extensionState} handlers={extensionHandlers} />
        )}
      </div>

      {error && <p style={{ color: "red", marginTop: 15 }}>Error: {error}</p>}
    </div>
  );
}