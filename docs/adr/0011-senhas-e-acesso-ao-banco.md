# 0011. Armazenamento de senhas e acesso ao banco

Estado: aceita.

## Decisão

- Senha com Argon2id (NSec.Cryptography sobre libsodium): 19456 KiB de memória, 2 iterações, paralelismo 1, sal de 16 bytes e hash de 32 bytes, gravada no formato PHC. Hash fora desse formato ou com parâmetros fora dos limites é recusado.
- A senha é normalizada em NFC, tem de 8 a 128 caracteres e é recusada quando ela, ou a parte antes dos números e símbolos finais, está na lista de senhas comuns.
- A migração é aplicada por quem administra o banco; a API nunca altera o esquema.
- A aplicação usa um login próprio, com leitura e escrita só no esquema `auth`, criado por `deploy/sql/criar-banco.sql`.
- Chaves estrangeiras não apagam em cascata.

## Lista de senhas comuns

- Arquivo: `src/Identity.Infrastructure/Passwords/common-passwords.txt`, embutido no binário.
- Origem: [SecLists](https://github.com/danielmiessler/SecLists), `Passwords/Common-Credentials/10k-most-common.txt`, commit `913b327317496d062bcc7cace524aaad8a693be2`.
- Licença: MIT, reproduzida em `common-passwords.LICENSE`, na mesma pasta.
- SHA-256: `68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce`.
