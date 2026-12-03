const { createAdminAuth } = require('./adminAuth');
const { hashPassword, verifyPassword } = require('./password');
const { generateTotpSecret, totpCode, verifyTotp, otpauthUri, base32Encode, base32Decode } = require('./totp');
const { signSession, verifySession, sessionCookie, clearSessionCookie } = require('./session');
const { AuthError } = require('./errors');

module.exports = {
  createAdminAuth, AuthError,
  hashPassword, verifyPassword,
  generateTotpSecret, totpCode, verifyTotp, otpauthUri, base32Encode, base32Decode,
  signSession, verifySession, sessionCookie, clearSessionCookie,
};
