import { argon2d, argon2id } from 'hash-wasm'
import { CryptoEngine } from 'kdbxweb'

const MAX_ARGON2_MEMORY_KIB = 512 * 1024
const MAX_ARGON2_ITERATIONS = 100
const MAX_ARGON2_PARALLELISM = 32

CryptoEngine.setArgon2Impl(async (password, salt, memory, iterations, length, parallelism, type, version) => {
  if (version !== 0x13 || (type !== CryptoEngine.Argon2TypeArgon2d && type !== CryptoEngine.Argon2TypeArgon2id)
    || memory < 1 || memory > MAX_ARGON2_MEMORY_KIB || iterations < 1 || iterations > MAX_ARGON2_ITERATIONS
    || parallelism < 1 || parallelism > MAX_ARGON2_PARALLELISM || length < 1 || length > 1024) {
    throw new Error('Unsupported KeePass key derivation parameters')
  }
  const hash = await (type === CryptoEngine.Argon2TypeArgon2d ? argon2d : argon2id)({
    password: new Uint8Array(password), salt: new Uint8Array(salt), memorySize: memory, iterations, parallelism, hashLength: length, outputType: 'binary',
  })
  if (!(hash instanceof Uint8Array) || hash.byteLength !== length) throw new Error('KeePass key derivation failed')
  return Uint8Array.from(hash).buffer
})
