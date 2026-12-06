# Boas práticas e dicas

Referências de base: OWASP ASVS 5, OWASP Top 10, OWASP API Security Top 10, OAuth 2.1, OpenID Connect Core, RFC 9700 (boas práticas de segurança do OAuth), NIST SP 800-63B (senhas e autenticação).

## Protocolo e tokens

1. **Use OAuth 2.1 e OIDC, não um protocolo próprio.** Authorization Code com PKCE para qualquer cliente com usuário; client credentials para sistema com sistema. Fluxo implícito e senha direta no cliente (ROPC) ficam desligados.
2. **Access token curto (5 a 15 minutos) e refresh token rotativo.** Cada uso do refresh gera um novo e invalida o anterior. Se um refresh antigo reaparecer, é roubo: revogue a família inteira.
3. **Refresh guardado só com hash no banco**, nunca em texto.
4. **Valide `iss`, `aud`, `exp`, `nbf` e assinatura em cada API.** Escopo e audiência por API evitam que um token de um sistema sirva em outro.
5. **Algoritmo de assinatura fixo (RS256 ou ES256).** Rejeite `none` e troca de algoritmo. Prefira ES256 ou EdDSA quando o ecossistema permitir.
6. **JWKS com rotação de chaves.** Publique a chave nova antes de usá-la e mantenha a antiga até os tokens dela vencerem. Ensaie a rotação, não só o plano.
7. **Revogação e introspecção** para os casos em que o token curto não basta (logout, conta desativada). Eventos de desativação avançam mais rápido que o vencimento.
8. **`redirect_uri` com correspondência exata**, sem curinga. Registre cada cliente com a lista de URIs permitidas.
9. **Parâmetros `state` e `nonce` obrigatórios**, mais `iss` na resposta para evitar mistura de provedores.
10. **Tokens fora de `localStorage`.** No navegador, prefira cookie `HttpOnly`, `Secure`, `SameSite` com o padrão BFF (o servidor do frontend guarda o token, o navegador só tem a sessão).
11. **Sender-constrained tokens (DPoP ou mTLS)** são um estudo interessante para a fase de endurecimento.

## Credenciais e senhas

12. **Hash com Argon2id** (ou, no mínimo, o PBKDF2 do Identity com iterações atuais) e sal por usuário. Nunca MD5, SHA simples ou criptografia reversível.
13. **Regra de senha do NIST:** mínimo de 8 caracteres (melhor 12), sem regra de composição obrigatória, sem expiração periódica, bloqueando senhas comuns e vazadas. Verificação contra a base Pwned Passwords por k-anonimato.
14. **Mesma resposta e mesmo tempo para "usuário inexistente" e "senha errada".** Execute o hash mesmo quando o usuário não existe, para não vazar por tempo.
15. **Bloqueio progressivo por conta e por IP**, com teto e sem revelar o bloqueio. Cuidado para o bloqueio não virar arma de negação de serviço contra uma conta alvo.
16. **Recuperação de senha com token de uso único, validade curta (15 a 60 min) e guardado com hash.** Ao trocar a senha, revogue todas as sessões e refresh tokens.
17. **Confirmação de e-mail antes de ativar a conta**, e resposta idêntica no registro e no esquecimento de senha para não revelar quem tem conta.

## MFA e passkeys

18. **Passkeys (WebAuthn) como primeira opção moderna**, TOTP como segunda, SMS só como último recurso (troca de chip).
19. **Códigos de recuperação** gerados uma vez, guardados com hash, uso único.
20. **Step-up:** ações sensíveis (trocar e-mail, apagar conta, conceder papel administrativo) pedem autenticação recente ou segundo fator de novo. Registre `acr` e `amr` no token.
21. **MFA obrigatório por papel**, não só opcional. Administradores sempre com MFA.

## Autorização

22. **Negue por padrão.** Sem permissão explícita, nenhum acesso.
23. **Comece com RBAC, mas modele permissões.** Papel é um pacote de permissões; o código checa permissão (`pedido:aprovar`), não o nome do papel. Isso permite evoluir para ABAC (regras por atributo) sem reescrever tudo.
24. **Papéis e permissões por aplicação (cliente) e por organização.** O mesmo usuário pode ser administrador num sistema e leitor em outro.
25. **Separação de funções:** quem cria um acesso não deve ser quem o aprova. Auditoria cobre os dois.
26. **Verificação de objeto, não só de rota.** Autorização no nível do recurso (o aluno é deste responsável?) evita IDOR, o problema mais comum de API.
27. **Menor privilégio e acesso com prazo:** concessões temporárias com data de fim.
28. **Contas de serviço com escopos mínimos**, segredo rotacionável e, melhor, assinatura por chave (`private_key_jwt`) em vez de segredo compartilhado.

## Sessões e dispositivos

29. **Tela de sessões ativas** com dispositivo, local aproximado e botão "encerrar". Alerta por e-mail em login de dispositivo novo.
30. **Logout de verdade:** encerra a sessão no servidor de identidade e notifica os clientes (back-channel logout).
31. **Cookies com prefixo `__Host-`**, `Secure`, `HttpOnly`, `SameSite=Lax` ou `Strict`, e proteção antifalsificação (CSRF) em todo formulário.

## Proteção da borda

32. **Rate limit em login, registro, recuperação, refresh e token.** Por IP e por conta, com proxies confiáveis só por configuração.
33. **Cabeçalhos de segurança:** CSP restrita, HSTS, `X-Content-Type-Options`, `Referrer-Policy`, `frame-ancestors none` (anti-clickjacking no login).
34. **Sem enumeração:** mesmas respostas e mesmos tempos para casos diferentes de falha.
35. **Proteção contra bots** no registro e na recuperação (desafio simples ou prova de trabalho) quando houver abuso.
36. **CORS fechado**, só origens registradas.

## Dados, privacidade e LGPD

37. **Dados mínimos:** a identidade guarda o necessário para entrar. O resto fica no Cadastro, ligado por um identificador opaco (GUID), nunca por CPF ou e-mail.
38. **Base legal e finalidade documentadas.** Consentimento registrado com data e versão do texto.
39. **Exclusão e anonimização:** conta apagada vira identificador anonimizado, preservando a trilha de auditoria sem dado pessoal.
40. **Logs sem dado pessoal, sem senha, sem token.** Registre identificadores, não e-mail nem nome.
41. **Criptografia em repouso para segredos** (chaves TOTP, chaves de assinatura) com chave mestra fora do banco.
42. **Retenção definida:** por quanto tempo ficam logs de login, sessões e eventos de auditoria.

## Auditoria e observabilidade

43. **Log de auditoria só de acréscimo:** login, falha, MFA, troca de senha, concessão e revogação de papel, criação de cliente. Quem, o quê, quando, de onde e resultado.
44. **Correlation ID** em toda requisição, propagado entre sistemas, para rastrear um login do portal até a API.
45. **Métricas de segurança:** taxa de falhas de login, bloqueios, refresh reutilizado, picos por IP. Alertas simples desde cedo.
46. **Relatório de acessos para revisão periódica** (quem tem acesso a quê), no estilo exigido em auditorias reais.

## Frontend

47. **Cuidado com anti-phishing no portal:** domínio fixo, sem iframe, mensagens que não revelam se a conta existe.
48. **Acessibilidade (WCAG 2.2 AA):** formulário de login é a tela mais usada; foco, rótulos, erros claros, gerenciador de senhas funcionando (`autocomplete` correto), sem bloquear colar senha.
49. **Responsivo e leve:** o portal de login precisa carregar rápido em celular.
50. **Console administrativo separado do portal do usuário**, com MFA obrigatório e sessão mais curta.

## Engenharia

51. **Modelo de ameaças (STRIDE) antes de cada fase de risco alto**, escrito em ADR.
52. **Testes negativos de segurança na CI:** reuso de refresh, `redirect_uri` forjado, token com `aud` errado, escalonamento de papel.
53. **Testes de integração com banco real** (Testcontainers), não só unitários.
54. **Varredura automática:** segredos (gitleaks), dependências (OSV ou Dependabot), código (semgrep ou CodeQL) na CI.
55. **Contrato público versionado:** OpenAPI e escopos documentados; mudança que quebra gera versão nova.
56. **Migrações aditivas e reversíveis**, nunca perda de dados.
57. **Segredos fora do repositório** (user-secrets em dev, variáveis ou cofre em produção) e `.gitignore` com chaves e certificados desde o primeiro commit.
58. **Backup e restauração testados.** Perder as chaves ou o banco de identidade derruba todos os sistemas.
59. **Ensaie a falha:** o que acontece quando o servidor de identidade cai? Tokens curtos validados localmente mantêm as APIs funcionando por alguns minutos; documente e teste isso.
60. **Registre decisões em ADR** (`docs/adr/`): por que OpenIddict, por que PostgreSQL, por que BFF. Em seis meses isso vale ouro.

## Para estudar (opcional)

- OpenIddict: documentação e exemplos de servidor com Authorization Code e PKCE.
- OWASP Cheat Sheets: Authentication, Session Management, Password Storage, JWT, OAuth2.
- RFC 9700 (OAuth 2.0 Security Best Current Practice).
- Padrão BFF (backend for frontend) para aplicações de navegador.
- Modelos de autorização: RBAC, ABAC, ReBAC (Zanzibar, OpenFGA, Cedar).
