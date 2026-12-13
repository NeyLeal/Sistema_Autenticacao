# 0015. Provedor OpenID Connect

Estado: aceita.

## Decisão

- OpenIddict 7.10.1 com armazenamento no EF Core, no esquema `auth`, chaves `Guid` e endpoints em modo passthrough: a API decide sessão, elegibilidade da conta e emissão.
- Só o fluxo de código com PKCE S256. Implícito, `request` e `request_uri` são recusados. `redirect_uri` é comparado de forma exata; URIs de cliente só HTTPS ou loopback.
- Emissor fixo em `Oidc:Issuer`, nunca derivado do cabeçalho Host; respostas do autorizador trazem `iss`. Fora do desenvolvimento a API não inicia sem emissor e certificados válidos, lidos de arquivo fora do repositório ou do repositório de certificados.
- `sub` é o identificador da pessoa. O access token leva só `sub`, escopos e `client_id`; e-mail só no ID token e no userinfo, com o escopo `email`.
- A cada troca de código ou de refresh token a conta é relida (ativa, e-mail confirmado, sem bloqueio) e a impressão SHA-256 do carimbo de segurança é comparada com a guardada na autorização; troca de senha, bloqueio ou desativação revogam a autorização. O carimbo nunca vai em token.
- Refresh token gira a cada uso, sem tolerância de reuso (reuso revoga a autorização), sem renovação deslizante e com limite de 7 dias contados do login.
- `endsession` exige `id_token_hint` da pessoa da sessão atual; caso contrário responde 400 sem efeito.
- Rotas anônimas do OIDC entram no limite por endereço; `/connect/*` responde com `no-store`; o corpo do token é limitado a 4096 bytes e ao tipo de formulário.
- Logs do OpenIddict em `Warning`, para que tokens, verificadores e e-mails não apareçam; auditoria só com `client_id` e identificador da autorização.
- Versões Microsoft 10.0.16 e fixação de `Microsoft.Bcl.Cryptography`, por avisos de vulnerabilidade na restauração.

## Consequências

- O portal precisa retomar o `retorno` recebido em `/entrar` depois do login.
- `prompt=login`, `max_age` e tela de consentimento ficam fora desta etapa.
- Clientes são cadastrados pelo comando `registrar-cliente`; não há API de administração.
- Descoberta e JWKS são públicas e podem ser colocadas em cache.
