// Pure Web Crypto API module for Zero-Knowledge Messaging
// - Salted key derivation: PBKDF2-SHA256 (200,000 iterations) -> AES-GCM 256-bit
// - Hybrid message encryption: RSA-OAEP (2048-bit, SHA-256) + AES-GCM (256-bit)

export const PBKDF2_ITERATIONS = 200000;
export const SALT_BYTE_LENGTH = 16;
export const IV_BYTE_LENGTH = 12;
export const RSA_MODULUS_LENGTH = 2048;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function assertWebCryptoAvailable() {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error(
      'Web Crypto API tidak tersedia. Pastikan halaman dibuka melalui HTTPS atau localhost.'
    );
  }
}

export function bytesToBase64(bytes) {
  const uint8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < uint8.length; i += chunkSize) {
    const slice = uint8.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, slice);
  }
  return btoa(binary);
}

export function base64ToBytes(base64) {
  const normalized = base64.replace(/\s+/g, '');
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function randomBytes(length) {
  assertWebCryptoAvailable();
  const buffer = new Uint8Array(length);
  window.crypto.getRandomValues(buffer);
  return buffer;
}

/**
 * Generate RSA-OAEP 2048-bit (SHA-256) key pair for a new user.
 */
export async function generateKeyPair() {
  assertWebCryptoAvailable();
  return window.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: RSA_MODULUS_LENGTH,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt']
  );
}

/**
 * Export RSA public key as SPKI base64 string.
 */
export async function exportPublicKey(publicKey) {
  assertWebCryptoAvailable();
  const spki = await window.crypto.subtle.exportKey('spki', publicKey);
  return bytesToBase64(new Uint8Array(spki));
}

/**
 * Import SPKI base64 string as RSA-OAEP public key for encryption.
 */
export async function importPublicKey(spkiBase64) {
  assertWebCryptoAvailable();
  const spkiBytes = base64ToBytes(spkiBase64);
  return window.crypto.subtle.importKey(
    'spki',
    spkiBytes,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    },
    false,
    ['encrypt']
  );
}

/**
 * Export RSA private key as PKCS8 base64 string (used only for tab-scoped sessionStorage).
 */
export async function exportPrivateKeyPkcs8(privateKey) {
  assertWebCryptoAvailable();
  const pkcs8 = await window.crypto.subtle.exportKey('pkcs8', privateKey);
  return bytesToBase64(new Uint8Array(pkcs8));
}

/**
 * Import PKCS8 base64 string back into a CryptoKey for decryption.
 */
export async function importPrivateKeyPkcs8(pkcs8Base64) {
  assertWebCryptoAvailable();
  const pkcs8Bytes = base64ToBytes(pkcs8Base64);
  return window.crypto.subtle.importKey(
    'pkcs8',
    pkcs8Bytes,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    },
    true,
    ['decrypt']
  );
}

/**
 * Derive an AES-GCM 256-bit wrapping key from user password + random salt via PBKDF2-SHA256.
 */
export async function deriveKeyFromPassword(password, saltBytes, iterations = PBKDF2_ITERATIONS) {
  assertWebCryptoAvailable();
  const passwordKey = await window.crypto.subtle.importKey(
    'raw',
    textEncoder.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256',
    },
    passwordKey,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt a user's RSA private key (PKCS8) with their password + unique random salt & IV.
 */
export async function encryptPrivateKey(privateKey, password) {
  assertWebCryptoAvailable();
  const pkcs8 = await window.crypto.subtle.exportKey('pkcs8', privateKey);
  const saltBytes = randomBytes(SALT_BYTE_LENGTH);
  const ivBytes = randomBytes(IV_BYTE_LENGTH);
  const wrappingKey = await deriveKeyFromPassword(password, saltBytes);

  const encryptedBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes,
    },
    wrappingKey,
    pkcs8
  );

  return {
    encryptedPrivateKey: bytesToBase64(new Uint8Array(encryptedBuffer)),
    salt: bytesToBase64(saltBytes),
    iv: bytesToBase64(ivBytes),
  };
}

/**
 * Decrypt a user's encrypted RSA private key using password + stored salt & IV.
 */
export async function decryptPrivateKey(encryptedPrivateKeyBase64, saltBase64, ivBase64, password) {
  assertWebCryptoAvailable();
  const encryptedBytes = base64ToBytes(encryptedPrivateKeyBase64);
  const saltBytes = base64ToBytes(saltBase64);
  const ivBytes = base64ToBytes(ivBase64);
  const wrappingKey = await deriveKeyFromPassword(password, saltBytes);

  let pkcs8Buffer;
  try {
    pkcs8Buffer = await window.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivBytes,
      },
      wrappingKey,
      encryptedBytes
    );
  } catch {
    throw new Error('Password tidak cocok untuk membuka kunci privat akun ini.');
  }

  return window.crypto.subtle.importKey(
    'pkcs8',
    pkcs8Buffer,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    },
    true,
    ['decrypt']
  );
}

/**
 * Hybrid encryption for anonymous message sending:
 * 1. Generate random AES-GCM 256-bit key + 12-byte IV.
 * 2. Encrypt plaintext with AES-GCM.
 * 3. Encrypt raw AES key with recipient's RSA-OAEP public key.
 */
export async function encryptMessage(plaintext, recipientPublicKeyBase64) {
  assertWebCryptoAvailable();
  const recipientPublicKey = await importPublicKey(recipientPublicKeyBase64);
  const aesKey = await window.crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256,
    },
    true,
    ['encrypt']
  );
  const ivBytes = randomBytes(IV_BYTE_LENGTH);

  const encryptedContentBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes,
    },
    aesKey,
    textEncoder.encode(plaintext)
  );

  const rawAesKey = await window.crypto.subtle.exportKey('raw', aesKey);
  const encryptedKeyBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'RSA-OAEP',
    },
    recipientPublicKey,
    rawAesKey
  );

  return {
    encryptedContent: bytesToBase64(new Uint8Array(encryptedContentBuffer)),
    encryptedKey: bytesToBase64(new Uint8Array(encryptedKeyBuffer)),
    iv: bytesToBase64(ivBytes),
  };
}

/**
 * Hybrid decryption performed exclusively inside recipient's browser.
 */
export async function decryptMessage(
  encryptedContentBase64,
  encryptedKeyBase64,
  ivBase64,
  recipientPrivateKey
) {
  assertWebCryptoAvailable();
  const encryptedKeyBytes = base64ToBytes(encryptedKeyBase64);
  const encryptedContentBytes = base64ToBytes(encryptedContentBase64);
  const ivBytes = base64ToBytes(ivBase64);

  const rawAesKeyBuffer = await window.crypto.subtle.decrypt(
    {
      name: 'RSA-OAEP',
    },
    recipientPrivateKey,
    encryptedKeyBytes
  );

  const aesKey = await window.crypto.subtle.importKey(
    'raw',
    rawAesKeyBuffer,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    ['decrypt']
  );

  const plaintextBuffer = await window.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes,
    },
    aesKey,
    encryptedContentBytes
  );

  return textDecoder.decode(plaintextBuffer);
}
