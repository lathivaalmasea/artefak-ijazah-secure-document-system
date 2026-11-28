"use strict";
const $ = (id) => document.getElementById(id);
let state = null;
let busy = false;
let desktopFlow = false;
let activeRequest = null;

function status(title, message, tone = "neutral") {
  $("resultTitle").textContent = title;
  $("resultMessage").textContent = message;
  $("result").dataset.tone = tone;
}

function decode(value) {
  const text = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(text + "=".repeat((4 - text.length % 4) % 4)), c => c.charCodeAt(0));
}

function encode(buffer) {
  const bytes = new Uint8Array(buffer);
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function buttons() {
  const supported = window.isSecureContext && !!window.PublicKeyCredential && !!navigator.credentials;
  $("register").disabled = busy || !state || state.registered || !supported;
  $("authenticate").disabled = busy || !state || !state.registered || !supported;
}

async function refresh() {
  const response = await fetch("/api/state", {cache: "no-store", credentials: "same-origin"});
  if (!response.ok) throw new Error("Data prototipe tidak dapat dibaca.");
  state = await response.json();
  $("origin").textContent = state.origin;
  $("rpId").textContent = state.rpId;
  $("registration").textContent = state.registered ? "Terdaftar" : "Belum terdaftar";
  buttons();
}

async function post(path, body = {}) {
  const response = await fetch(path, {
    method: "POST", credentials: "same-origin", cache: "no-store",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": state.csrf},
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) {
    const error = new Error(data.message || "Verifikasi server gagal.");
    error.verificationTitle = data.title || "Verifikasi Gagal";
    throw error;
  }
  return data;
}

function serialize(credential, registration) {
  const response = credential.response;
  const result = {
    id: credential.id, rawId: encode(credential.rawId), type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {clientDataJSON: encode(response.clientDataJSON)},
  };
  if (credential.authenticatorAttachment) result.authenticatorAttachment = credential.authenticatorAttachment;
  if (registration) {
    result.response.attestationObject = encode(response.attestationObject);
    if (response.getTransports) result.response.transports = response.getTransports();
  } else {
    result.response.authenticatorData = encode(response.authenticatorData);
    result.response.signature = encode(response.signature);
    if (response.userHandle !== null) result.response.userHandle = encode(response.userHandle);
  }
  return result;
}

async function run(registration) {
  if (busy || !state) return;
  busy = true;
  buttons();
  const kind = registration ? "register" : "authenticate";
  let timer = null;
  let begun = false;
  let completing = false;
  status("Menunggu Browser", "Pilih iPhone atau perangkat lain pada dialog Passkey browser.");
  try {
    const options = await post(`/api/${kind}/begin`);
    begun = true;
    const abort = new AbortController();
    const request = {abort, completing: false, reason: null};
    activeRequest = request;
    buttons();
    timer = setTimeout(() => {
      if (request.reason === null) request.reason = "expired";
      abort.abort();
      buttons();
    }, options.expiresInMs);
    const publicKey = options.publicKey;
    publicKey.challenge = decode(publicKey.challenge);
    if (registration) {
      publicKey.user.id = decode(publicKey.user.id);
      for (const item of publicKey.excludeCredentials || []) item.id = decode(item.id);
    } else {
      for (const item of publicKey.allowCredentials || []) item.id = decode(item.id);
    }
    const credential = registration
      ? await navigator.credentials.create({publicKey, signal: abort.signal})
      : await navigator.credentials.get({publicKey, signal: abort.signal});
    clearTimeout(timer);
    if (!credential) throw new Error("Browser tidak mengembalikan credential.");
    status("Memverifikasi Respons", "Server memeriksa challenge, origin, RP ID, dan respons WebAuthn.");
    completing = true;
    request.completing = true;
    buttons();
    const result = await post(`/api/${kind}/complete`, serialize(credential, registration));
    if (result.ok !== true) throw new Error("Server tidak mengonfirmasi keberhasilan.");
    await refresh();
    status(result.title, desktopFlow
      ? (registration ? "Passkey terdaftar. Kembali ke Artefak Ijazah untuk melakukan autentikasi."
                      : "Verifikasi Berhasil. Silakan kembali ke Artefak Ijazah.")
      : result.message, "success");
    // Tabs opened externally by Windows usually cannot be closed by script.
    // Only attempt closure for a script-opened tab; never close the browser.
    if (desktopFlow && !registration && window.opener) window.close();
  } catch (error) {
    if (!completing && begun && (error.name === "NotAllowedError" || error.name === "AbortError")) {
      try {
        const stopped = await post(`/api/${kind}/cancel`, {reason: activeRequest?.reason === "user" ? "user" : "browser"});
        status(stopped.title, stopped.message, "error");
      } catch (stopError) {
        status(stopError.verificationTitle || "Verifikasi Gagal", stopError.message, "error");
      }
    } else if (error.name === "SecurityError") {
      status("Verifikasi Gagal", "Browser menolak origin atau RP ID; gunakan alamat localhost yang ditetapkan.", "error");
    } else {
      status(error.verificationTitle || "Verifikasi Gagal", error.message || "Permintaan tidak dapat diselesaikan.", "error");
    }
  } finally {
    clearTimeout(timer);
    activeRequest = null;
    busy = false;
    buttons();
  }
}

$("register").addEventListener("click", () => run(true));
$("authenticate").addEventListener("click", () => run(false));
refresh().then(async () => {
  const fragment = new URLSearchParams(location.hash.slice(1));
  if (fragment.has("desktop")) {
    const ticket = fragment.get("desktop");
    history.replaceState(null, "", "/");
    const claimed = await post("/api/desktop/claim", {ticket});
    state.csrf = claimed.csrf;
    desktopFlow = true;
    $("register").hidden = claimed.kind !== "register";
    $("authenticate").hidden = claimed.kind === "register";
    status("Menunggu Verifikasi", claimed.kind === "register"
      ? "Tekan Daftarkan Passkey untuk pendaftaran yang telah disetujui Administrator."
      : "Tekan Autentikasi Passkey untuk melanjutkan permintaan PySide6.");
    return;
  }
  if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) {
    status("Browser Tidak Mendukung", "Gunakan Chrome atau Edge terbaru dan buka melalui localhost.", "error");
  } else {
    status("Siap Diuji", state.registered ? "Passkey tersedia; mulai autentikasi menggunakan iPhone Anda." : "Daftarkan Passkey baru melalui pilihan perangkat pada browser.");
  }
}).catch(error => status("Server Tidak Tersedia", error.message, "error"));
