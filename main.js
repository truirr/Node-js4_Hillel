import { createHash, pbkdf2Sync, randomBytes, timingSafeEqual } from 'crypto';

console.log('#58. JavaScript homework example file');

function generateHash(input) {
  return createHash('sha256').update(input).digest('hex');
}

function generatePasswordHash(
  password,
  salt,
  iterations = 10000,
  keylen = 64,
  digest = 'sha512'
) {
  return pbkdf2Sync(password, salt, iterations, keylen, digest).toString('hex');
}

function verifyPassword(
  inputPassword,
  storedHash,
  salt,
  iterations = 10000,
  keylen = 64,
  digest = 'sha512'
) {
  const inputHash = generatePasswordHash(
    inputPassword,
    salt,
    iterations,
    keylen,
    digest
  );

  const storedHashBuffer = Buffer.from(storedHash, 'hex');
  const inputHashBuffer = Buffer.from(inputHash, 'hex');

  if (storedHashBuffer.length !== inputHashBuffer.length) {
    return false;
  }

  return timingSafeEqual(storedHashBuffer, inputHashBuffer);
}

const textHash = generateHash('Hello, World!');
console.log('SHA-256 hash:', textHash);

const password = 'superSecret123';
const salt = randomBytes(16).toString('hex');
const passwordHash = generatePasswordHash(password, salt);

console.log('Salt:', salt);
console.log('Password hash:', passwordHash);

const isCorrectPassword = verifyPassword(password, passwordHash, salt);
console.log(isCorrectPassword ? 'Пароль вірний.' : 'Пароль невірний.');

const isWrongPassword = verifyPassword('wrongPassword', passwordHash, salt);
console.log(isWrongPassword ? 'Пароль вірний.' : 'Пароль невірний.');

export { generateHash, generatePasswordHash, verifyPassword };