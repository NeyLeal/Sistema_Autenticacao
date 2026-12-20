# Sistema_Autenticacao

Sistema unificado de autenticação e autorização (identidade e acesso), com frontend próprio de uso e administração. É o primeiro de uma família de sistemas corporativos reproduzidos para estudo, que conversam entre si: este emite a identidade e decide o acesso; os demais (cadastro, notificações, pedidos e outros) confiam nele.

## Estado

Fase 1: contas. A API faz o registro com confirmação de e-mail, o convite de administrador por comando, a entrada e a saída com sessão no servidor, a recuperação de senha e o segundo fator (TOTP, passkeys e códigos de recuperação). O portal web (`src/Identity.Web`) usa essas rotas e, por enquanto, roda só no desenvolvimento.

## Como rodar

Requisitos: SDK do .NET 10, Docker com Compose e PowerShell. Rode os comandos na raiz do repositório, na mesma janela.

1. Crie `deploy/.env` com duas senhas locais, uma do administrador do banco e outra da aplicação (o arquivo fica fora do Git; o modelo é `deploy/.env.example`). Se o arquivo já existir sem `AUTH_APP_PASSWORD`, o comando só acrescenta essa linha:

   ```powershell
   if (-not (Test-Path deploy/.env)) { $nova = 'Sa-' + [guid]::NewGuid().ToString('N'); Set-Content deploy/.env "MSSQL_SA_PASSWORD=$nova" -Encoding ascii }
   if (-not (Select-String -Quiet 'AUTH_APP_PASSWORD' deploy/.env)) { $nova = 'App-' + [guid]::NewGuid().ToString('N'); Add-Content deploy/.env "AUTH_APP_PASSWORD=$nova" -Encoding ascii }
   ```

2. Suba o SQL Server (`127.0.0.1:14333`) e a caixa de e-mail de teste (`http://127.0.0.1:8025`, SMTP em `127.0.0.1:1025`):

   ```powershell
   docker compose -f deploy/docker-compose.yml up -d --wait
   ```

3. Crie o banco e o login restrito da aplicação:

   ```powershell
   $config = Get-Content -Raw deploy/.env | ConvertFrom-StringData
   $login = 'sistema_autenticacao_app'
   $senhaAdmin = $config.MSSQL_SA_PASSWORD
   $senhaApp = $config.AUTH_APP_PASSWORD
   $env:AUTH_APP_PASSWORD = $senhaApp
   docker compose -f deploy/docker-compose.yml exec -e AUTH_APP_PASSWORD sqlserver bash /opt/sql/criar-banco.sh
   Remove-Item Env:AUTH_APP_PASSWORD
   ```

4. Aplique a migração com a conexão administrativa (a API nunca altera o esquema; `TrustServerCertificate` só serve para o ambiente local):

   ```powershell
   $env:ConnectionStrings__IdentityAdmin = "Server=127.0.0.1,14333;Database=SistemaAutenticacao;User ID=sa;Password=$senhaAdmin;TrustServerCertificate=True"
   dotnet tool restore
   dotnet ef database update --project src/Identity.Infrastructure --startup-project src/Identity.Api
   ```

5. Guarde a string de conexão da aplicação fora do repositório e teste:

   ```powershell
   $conexao = "Server=127.0.0.1,14333;Database=SistemaAutenticacao;User ID=$login;Password=$senhaApp;TrustServerCertificate=True"
   dotnet user-secrets set "ConnectionStrings:Identity" $conexao --project src/Identity.Api
   $env:ConnectionStrings__Identity = $conexao
   dotnet test SistemaAutenticacao.slnx
   Remove-Item Env:ConnectionStrings__IdentityAdmin, Env:ConnectionStrings__Identity
   ```

   Os testes de banco criam e apagam bancos temporários com a conexão de `ConnectionStrings__IdentityAdmin`; sem a variável, usam o SQL Server do Compose com a senha de `deploy/.env`. Fora do desenvolvimento, a aplicação recebe a conexão pela variável de ambiente `ConnectionStrings__Identity`.

6. Confie no certificado de desenvolvimento (uma vez; o Windows pede confirmação) e suba a API:

   ```powershell
   dotnet dev-certs https --trust
   dotnet run --project src/Identity.Api
   ```

7. Confira `https://localhost:5443/health/live` (processo no ar) e `https://localhost:5443/health/ready` (banco acessível). `http://localhost:5080` redireciona para HTTPS.

### Portal web

Requisitos: Node.js 24.15 ou mais novo, com a API no ar em `https://localhost:5443`.

1. Exporte o certificado de desenvolvimento para fora do repositório (gera `portal.pem` e `portal.key`; a chave fica sem senha, então não copie esses arquivos para outro lugar):

   ```powershell
   $pasta = Join-Path $env:LOCALAPPDATA 'sistema-autenticacao'
   New-Item -ItemType Directory -Force $pasta | Out-Null
   dotnet dev-certs https --export-path (Join-Path $pasta 'portal.pem') --format PEM --no-password
   $env:PORTAL_CERT_PATH = Join-Path $pasta 'portal.pem'
   $env:PORTAL_KEY_PATH = Join-Path $pasta 'portal.key'
   ```

2. Instale e suba o portal em `https://localhost:5173`. Ele encaminha `/api` para a API, na mesma origem:

   ```powershell
   npm --prefix src/Identity.Web ci
   npm --prefix src/Identity.Web run dev
   ```

Depois de entrar (ou com a sessão já aberta), `/entrar` retoma o `retorno` enviado pelo autorizador, e em desenvolvimento e preview `/connect/` passa pelo mesmo proxy de `/api`.

3. Para conferir: `npm --prefix src/Identity.Web run lint`, `run typecheck`, `run test` e `run build`. O `run preview` serve o build em `https://localhost:4173` com a política de conteúdo restrita.

Os testes de ponta a ponta (`tests/Identity.E2E`) usam o Microsoft Edge já instalado, o portal em `preview` e a API ligada ao Compose. Faça o build antes e suba a API com um limite alto, para os fluxos não esbarrarem nele:

```powershell
$env:RateLimits__RequestsPerMinutePerAddress = '1000'
$env:Registration__PublicOrigin = 'https://localhost:4173'
dotnet run --project src/Identity.Api --no-launch-profile --urls https://localhost:5443
```

Esse modo sem perfil também precisa de `ASPNETCORE_ENVIRONMENT=Development`, `Smtp__Host=127.0.0.1`, `Smtp__Port=1025`, `Smtp__Security=None` e `Smtp__Sender`, com os valores de `src/Identity.Api/Properties/launchSettings.json`. Em outra janela, com `PORTAL_CERT_PATH` e `PORTAL_KEY_PATH` definidas:

```powershell
npm --prefix tests/Identity.E2E ci
npm --prefix tests/Identity.E2E test
```

O teste do retorno ao autorizador só roda com `PORTAL_E2E_CLIENT_ID` apontando para um cliente público registrado (`registrar-cliente`) com o redirect `http://127.0.0.1:9123/retorno`. O teste do limite de pedidos só roda com `PORTAL_E2E_LIMITE=1` e a API no limite padrão. As capturas de tela só são gravadas quando `PORTAL_E2E_CAPTURAS` aponta para uma pasta fora do repositório.

### Registro, confirmação e convite

Com a API no ar, peça o registro, abra a caixa de teste em `http://127.0.0.1:8025`, copie o código que vem depois de `#token=` no link e confirme (com o portal no ar, basta abrir o link):

```powershell
Invoke-RestMethod https://localhost:5443/api/v1/contas/registro -Method Post -ContentType 'application/json' -Body (@{ email = 'pessoa@example.com' } | ConvertTo-Json)
$codigo = Read-Host 'Código do e-mail'
$escolhida = Read-Host 'Senha nova'
Invoke-RestMethod https://localhost:5443/api/v1/contas/confirmacao -Method Post -ContentType 'application/json; charset=utf-8' -Body (@{ token = $codigo; senha = $escolhida } | ConvertTo-Json)
```

Um administrador nasce só por convite, enviado por este comando no computador do servidor (não existe rota HTTP para isso). O convite vale 72 horas; a confirmação de registro, 24:

```powershell
dotnet run --project src/Identity.Api -- convidar-administrador admin@example.com
```

### Entrar, sair e recuperar a senha

Entrar e sair pedem um token antifalsificação, enviado no cabeçalho `X-CSRF-TOKEN` junto com os cookies. Peça um token novo depois de entrar:

```powershell
$base = 'https://localhost:5443/api/v1'
$token = (Invoke-RestMethod "$base/sessao/antiforgery" -SessionVariable navegador).token
$senha = Read-Host 'Senha'
Invoke-RestMethod "$base/sessao" -Method Post -WebSession $navegador -Headers @{ 'X-CSRF-TOKEN' = $token } -ContentType 'application/json; charset=utf-8' -Body (@{ email = 'pessoa@example.com'; senha = $senha } | ConvertTo-Json)
Invoke-RestMethod "$base/sessao" -WebSession $navegador
$token = (Invoke-RestMethod "$base/sessao/antiforgery" -WebSession $navegador).token
Invoke-RestMethod "$base/sessao" -Method Delete -WebSession $navegador -Headers @{ 'X-CSRF-TOKEN' = $token }
```

Para trocar a senha esquecida, peça o link, copie da caixa de teste o código que vem depois de `#token=` e redefina:

```powershell
Invoke-RestMethod "$base/contas/recuperacao" -Method Post -ContentType 'application/json' -Body (@{ email = 'pessoa@example.com' } | ConvertTo-Json)
$codigo = Read-Host 'Código do e-mail'
$nova = Read-Host 'Senha nova'
Invoke-RestMethod "$base/contas/redefinicao" -Method Post -ContentType 'application/json; charset=utf-8' -Body (@{ token = $codigo; senha = $nova } | ConvertTo-Json)
```

A sessão vale 1 hora sem uso e 24 horas no total. Cinco senhas erradas seguidas bloqueiam a conta por 15 minutos. O link de redefinição vale 30 minutos. O pedido do token antifalsificação entra no limite por endereço.

### Configuração de e-mail, sessão e limites

No desenvolvimento, `dotnet run` já aponta para a caixa de teste. Fora dele, defina por variável de ambiente (`__` separa os níveis):

| Chave | Uso | Padrão |
|---|---|---|
| `Registration:PublicOrigin` | Origem usada no link do e-mail (HTTPS, sem caminho) | obrigatório |
| `Smtp:Host`, `Smtp:Port` | Servidor de envio | host obrigatório, porta 587 |
| `Smtp:Security` | `StartTls` ou `SslOnConnect` | `StartTls` |
| `Smtp:Sender` | Remetente | obrigatório |
| `Smtp:UserName`, `Smtp:Password` | Credenciais, nunca em arquivo versionado | sem autenticação |
| `DataProtection:KeysPath` | Pasta das chaves que protegem o cookie (caminho absoluto, fora do repositório) | pasta de dados locais do usuário |
| `RateLimits:RequestsPerMinutePerAddress` | Pedidos por minuto por endereço nas rotas anônimas | 5 |
| `Mfa:EncryptionKey` | Chave que cifra os segredos TOTP (32 bytes em base64), nunca em arquivo versionado | sem TOTP |
| `RateLimits:MfaRequestsPerMinutePerAddress`, `:MfaRequestsPerMinutePerAccount` | Pedidos por minuto nas rotas de segundo fator, por endereço e por conta | 20 e 30 |
| `RateLimits:MfaThrottleAuditsPerMinute` | Teto, por instância, de bloqueios 429 por endereço gravados na trilha de segundo fator | 60 |
| `RateLimits:ServiceRequestsPerMinutePerAddress` | Pedidos por minuto por endereço em revogação, introspecção, decisão de autorização e descoberta com JWKS, cada grupo com contagem própria | 600 |
| `Oidc:MasterKey` | Chave mestra (32 bytes em base64), nunca em arquivo versionado; liga as chaves geradas e rotacionadas pelo servidor | sem rotação |
| `Registration:EmailsPerHourPerRecipient` | Mensagens por hora por destinatário | 3 |
| `Hashing:MaximumConcurrency` | Cálculos de senha simultâneos | 4 |
| `Oidc:Issuer` | Emissor OIDC (HTTPS, sem caminho); sai no `iss` com barra final | obrigatório fora do desenvolvimento |
| `Oidc:SigningCertificate:Path`, `:Passphrase` ou `:Thumbprint` | Certificado de assinatura (arquivo absoluto fora do repositório ou repositório de certificados) | obrigatório fora do desenvolvimento sem `Oidc:MasterKey` |
| `Oidc:EncryptionCertificate:Path`, `:Passphrase` ou `:Thumbprint` | Certificado de cifragem dos tokens | obrigatório fora do desenvolvimento sem `Oidc:MasterKey` |

Para encerrar: `docker compose -f deploy/docker-compose.yml down` (com `-v`, os dados do banco são apagados).

### Segundo fator

A conta pode usar TOTP (aplicativo autenticador), passkeys e dez códigos de recuperação de uso único. É obrigatório para administradores e opcional para os demais. As rotas ficam em `/api/v1/mfa`; o portal ainda não tem telas para elas.

- Quem tem fator, ou é administrador, recebe `200` com a etapa pendente em vez da sessão. O cookie `__Host-mfa` vale 10 minutos e só serve para o segundo passo ou para o primeiro cadastro.
- Incluir ou remover fator e gerar novos códigos pedem antes uma prova recente em `/api/v1/mfa/reautenticacao`.
- Abrir um cadastro de TOTP ou um desafio de passkey devolve `cerimonia`, um identificador de uso único que a confirmação precisa enviar no corpo. Nas passkeys, as opções do WebAuthn vêm em `opcoes`; na reautenticação, o pedido das opções informa a `operacao`.
- A chave que cifra os segredos TOTP (32 bytes em base64) fica fora do banco e do repositório, em `Mfa:EncryptionKey`, igual em todas as instâncias. Sem ela, o cadastro e a conferência de TOTP respondem 503. Trocar a chave invalida os cadastros TOTP existentes.

  ```powershell
  $bytes = New-Object byte[] 32
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  dotnet user-secrets set "Mfa:EncryptionKey" ([Convert]::ToBase64String($bytes)) --project src/Identity.Api
  ```

- Quem perdeu os fatores e os códigos depende do operador do servidor. Só emite a autorização quem tem uma credencial administrativa do banco: o login da aplicação pertence ao papel `identity_app`, que não pode criar nem reescrever autorizações de recuperação. Em instalação existente, rode `deploy/sql/criar-banco.sql` de novo para incluir o login no papel. Depois de conferir a identidade da pessoa, o operador informa a própria credencial apenas na sessão do terminal, sem gravá-la na configuração da aplicação:

  ```powershell
  $env:ConnectionStrings__IdentityOperator = Read-Host 'Conexão do operador'
  dotnet run --project src/Identity.Api -- recuperar-mfa <email>
  Remove-Item Env:ConnectionStrings__IdentityOperator
  ```

  O comando se recusa a rodar com a saída redirecionada, para a autorização não parar em arquivo ou log. Entregue-a uma única vez, direto à pessoa cuja identidade foi conferida, presencialmente ou em chamada de voz ou vídeo em que ela seja reconhecida; nunca por e-mail, chat ou chamado.

  O comando revoga fatores, códigos, sessões e autorizações da conta e mostra uma autorização de uso único, válida por 30 minutos. A pessoa entra com a senha, apresenta a autorização e cadastra um novo fator.
- A migração `SegundoFator` é aplicada como as demais, fora da inicialização da API (passo 4).

### Provedor OpenID Connect

A API emite tokens pelo fluxo de código com PKCE S256 (`/connect/authorize`, `/connect/token`, `/connect/userinfo`, `/connect/endsession`, `/connect/revoke`, `/connect/introspect`; descoberta em `/.well-known/openid-configuration`). Sem sessão, o autorizador envia a pessoa para `/entrar` com o caminho de retorno; o portal precisa retomá-lo depois do login. O `sub` é o identificador da pessoa. Access token e ID token valem 10 minutos; o refresh token vale 7 dias contados do login, gira a cada uso e o reuso revoga a autorização.

Cadastro de cliente (o segredo de cliente confidencial aparece uma única vez):

```powershell
dotnet run --project src/Identity.Api -- registrar-cliente <client-id> <publico|confidencial> <nome> [<redirect-uri>[,...] [<logout-uri>[,...]]] [--refresh] [--recurso] [--audiencias=<client-id>[,...]] [--servico=<escopo>[,...]]
```

- **Recurso** (`--recurso`): cliente confidencial que pode consultar `/connect/introspect` sobre tokens destinados a ele. Token ativo de pessoa traz o `sub` (identificador da pessoa), sem nome nem e-mail.
- **Audiências** (`--audiencias`): recursos, já cadastrados, aos quais os tokens do cliente se destinam. Sem audiência, o token nunca aparece como ativo na introspecção.
- **Serviço** (`--servico`): cliente confidencial, sem URIs, que usa `client_credentials` só com os escopos cadastrados; exige `--audiencias`.

Só clientes cadastrados a partir desta versão recebem a permissão de revogação.

#### Papéis e permissões

Cada recurso tem os próprios papéis e permissões (nomes de 2 a 64 caracteres: letra minúscula seguida de letras, números, `_ . : -`). A administração é por comando, na máquina do servidor:

```powershell
dotnet run --project src/Identity.Api -- gerir-autorizacao criar-permissao <recurso> <permissao>
dotnet run --project src/Identity.Api -- gerir-autorizacao criar-papel <recurso> <papel>
dotnet run --project src/Identity.Api -- gerir-autorizacao incluir-permissao <recurso> <papel> <permissao>
dotnet run --project src/Identity.Api -- gerir-autorizacao atribuir-papel <recurso> <papel> <e-mail> [<organizacao-id>]
dotnet run --project src/Identity.Api -- gerir-autorizacao listar <recurso> [<e-mail> [<organizacao-id>]]
dotnet run --project src/Identity.Api -- gerir-autorizacao permitir-papeis <client-id>
```

`retirar-permissao`, `remover-papel` e `retirar-papeis` desfazem as ações. Cliente liberado por `permitir-papeis` pode pedir o escopo `roles`; o userinfo e a introspecção passam a trazer `roles` e `permissions` do recurso de destino. O recurso também pode perguntar uma permissão por vez:

```http
POST /api/v1/autorizacao/decisao
Authorization: Basic <client-id:segredo do recurso em base64>
Content-Type: application/json

{"sub":"<sub da pessoa>","permissao":"pedidos.ler"}
```

A resposta é `{"permitido":true}` ou `{"permitido":false}`. Qualquer outra resposta deve ser tratada como negada. Só pessoas recebem permissão: um `sub` igual ao `client-id` de um cliente cadastrado é sempre negado. Em banco já existente, rode de novo o passo 3 da instalação local, que chama `bash /opt/sql/criar-banco.sh` e valida os valores antes do SQL (cria o esquema `audit`, retira a permissão de apagar eventos e libera só o expurgo dos vencidos) antes de aplicar a migração.

#### Chaves de assinatura e de cifragem

Com `Oidc:MasterKey`, o servidor gera as chaves, grava no banco cifradas pela chave mestra e rotaciona a cada 90 dias. A próxima chave é publicada no JWKS 7 dias antes de passar a emitir, e a anterior vale por mais 8 dias. Quem consome o JWKS deve renovar o cache em até 24 horas. Os certificados já configurados só validam tokens antigos nos primeiros 8 dias e depois podem sair da configuração. Todas as instâncias precisam da mesma chave mestra e do mesmo emissor. Depois de ligada a rotação, iniciar sem a chave mestra deixa as rotas OIDC em 503. Registro de chave apagado ou incompleto também responde 503: restaure o banco ou rode a rotação de emergência.

Gerar uma chave mestra:

```powershell
[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
```

Vazamento de chave de assinatura ou de cifragem, na máquina do servidor e com a mesma configuração da API:

```powershell
dotnet run --project src/Identity.Api -- rotacionar-chaves-emergencia
```

O comando espera os pedidos `/connect` em andamento (até 25 segundos; se não conseguir, falha sem alterar nada e pode ser repetido), substitui todas as chaves e revoga todas as autorizações e tokens, inclusive os de serviço. Pessoas precisam entrar de novo nos aplicativos. Consumidores que guardam o JWKS em cache precisam descartá-lo, senão continuam aceitando ID tokens assinados com a chave antiga.

Vazamento da chave mestra: pare as instâncias, troque `Oidc:MasterKey`, remova a configuração de certificados, rode o mesmo comando e só então inicie as instâncias.

Para testar: suba o Compose, cadastre um cliente público com `redirect-uri` HTTPS (em desenvolvimento, também `http://127.0.0.1` ou `http://[::1]`; o nome `localhost` e o http fora de loopback são recusados), gere `code_verifier` e `code_challenge` (SHA-256 em base64url), abra `/connect/authorize` com `response_type=code`, `code_challenge_method=S256`, `scope=openid email` e troque o `code` em `POST /connect/token` (`application/x-www-form-urlencoded`).

## Documentação

- [Plano de implementação](docs/plano.md): escopo, arquitetura proposta, fases e critérios de pronto.
- [Boas práticas e dicas](docs/dicas.md): o que considerar num sistema de identidade e acesso.
- [Roadmap de sistemas](docs/roadmap-sistemas.md): ordem de construção dos sistemas e como eles se integram.
- [Decisões de arquitetura](docs/adr/): uma decisão por arquivo, com o modelo de ameaças inicial.
- [Política de segurança](SECURITY.md): como relatar uma vulnerabilidade.

## Fluxo de branches

- `main`: estável, só recebe PR vindo da `develop` depois de testada.
- `develop`: integração. Toda tarefa sai dela e volta por pull request.
- Tarefas: `feature/`, `fix/`, `chore/`, `docs/`, seguidas de uma descrição curta em minúsculas com hífens.
- Commits convencionais: `feat(escopo): resumo`, `fix(escopo): resumo`.

## Licença

MIT.
