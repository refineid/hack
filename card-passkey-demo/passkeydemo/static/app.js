// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
// The browser half of the ceremony: ask the server for options, hand them to
// the authenticator, and send back exactly what it produced.

const statusElement = document.getElementById("status");
const compose = document.getElementById("compose");
const tokenField = document.getElementById("token");
const nameField = document.getElementById("name");

function setStatus(text) {
  statusElement.textContent = text;
}

function base64urlToBuffer(text) {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes.buffer;
}

function bufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function postJson(path, payload) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await response.json().catch(() => ({ error: "The server did not answer." }));
  if (!response.ok) {
    throw new Error(data.error || "The server refused the request.");
  }
  return data;
}

function creationOptions(options) {
  return {
    ...options,
    challenge: base64urlToBuffer(options.challenge),
    user: { ...options.user, id: base64urlToBuffer(options.user.id) },
    excludeCredentials: [],
  };
}

function requestOptions(options) {
  return {
    ...options,
    challenge: base64urlToBuffer(options.challenge),
    allowCredentials: [],
  };
}

function serializedCredential(credential) {
  const response = credential.response;
  const serialized = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    clientExtensionResults: {},
    response: { clientDataJSON: bufferToBase64url(response.clientDataJSON) },
  };
  if (credential.authenticatorAttachment) {
    serialized.authenticatorAttachment = credential.authenticatorAttachment;
  }
  if (response.attestationObject) {
    serialized.response.attestationObject = bufferToBase64url(response.attestationObject);
  }
  if (response.authenticatorData) {
    serialized.response.authenticatorData = bufferToBase64url(response.authenticatorData);
  }
  if (response.signature) {
    serialized.response.signature = bufferToBase64url(response.signature);
  }
  if (response.userHandle) {
    serialized.response.userHandle = bufferToBase64url(response.userHandle);
  }
  return serialized;
}

function signedIn(result) {
  tokenField.value = result.token;
  compose.hidden = false;
  setStatus("Signed in as " + result.name + ".");
}

document.getElementById("create").addEventListener("click", async () => {
  setStatus("Waiting for the authenticator.");
  try {
    const options = await postJson("/api/register/options", { name: nameField.value.trim() });
    const credential = await navigator.credentials.create({ publicKey: creationOptions(options) });
    if (!credential) {
      throw new Error("The authenticator returned no credential.");
    }
    signedIn(await postJson("/api/register/verify", { credential: serializedCredential(credential) }));
  } catch (error) {
    setStatus(error.message);
  }
});

document.getElementById("signin").addEventListener("click", async () => {
  setStatus("Waiting for the authenticator.");
  try {
    const options = await postJson("/api/signin/options", {});
    const credential = await navigator.credentials.get({ publicKey: requestOptions(options) });
    if (!credential) {
      throw new Error("The authenticator returned no assertion.");
    }
    signedIn(await postJson("/api/signin/verify", { credential: serializedCredential(credential) }));
  } catch (error) {
    setStatus(error.message);
  }
});
