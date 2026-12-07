# Plano de implementação

As decisões tomadas estão na seção 3. O restante é proposta.

## 1. Objetivo

Um provedor único de identidade e acesso para todos os sistemas da família:

- **Autenticação:** provar quem é a pessoa ou o sistema (senha, MFA, passkey, login social).
- **Autorização:** decidir o que ela pode fazer em cada sistema (papéis, permissões, escopos, organizações).
- **Frontend:** portal de login e consentimento, autoatendimento da conta e console administrativo.

Quem autentica também autoriza: o token emitido já carrega os papéis e escopos, e existe um endpoint de decisão para casos que o token não resolve.

## 2. Escopo

Dentro:
- Contas de usuário e de serviço (máquina a máquina).
- OAuth 2.1 e OpenID Connect como protocolo padrão com os demais sistemas.
- Papéis, permissões, escopos e organizações (multi-tenant).
- MFA, recuperação de conta, sessões e dispositivos.
- Auditoria de tudo que muda acesso.
- Console administrativo e portal do usuário.

Fora (fica no sistema de Cadastro): dados cadastrais completos da pessoa, documentos, endereços, histórico. A identidade guarda só o necessário para entrar: identificador, e-mail, credenciais, estado da conta e um identificador de pessoa que aponta para o Cadastro.

## 3. Arquitetura

| Parte | Proposta | Motivo |
|---|---|---|
| Servidor de identidade | .NET 10, ASP.NET Core, ASP.NET Core Identity + OpenIddict | OpenIddict é gratuito e implementa OIDC de verdade, o que é o objetivo de estudo |
| Banco | SQL Server (edição Developer, gratuita para desenvolvimento) | Roda localmente ou em contêiner |
| Cache e limites | Redis (a partir da fase de produção local) | Rate limit e bloqueio compartilhados entre instâncias |
| Frontend | React, TypeScript, Vite e Tailwind CSS (portal e console) | Cookie de sessão na mesma origem, sem token no navegador |
| Mensageria | Outbox no banco e um broker (RabbitMQ) quando houver o segundo sistema | Eventos de usuário criado, desativado e papel alterado |
| Observabilidade | OpenTelemetry, logs estruturados, painel Grafana local | Rastrear um login entre sistemas |
| Infra local | Docker Compose (identidade, banco, redis, e-mail de teste) | Qualquer um sobe com um comando |
| Testes | xUnit, WebApplicationFactory, Testcontainers, Vitest e Playwright para o frontend | Integração real desde o início |

### Decisões tomadas

| Tema | Decisão |
|---|---|
| Servidor de identidade | OpenIddict com ASP.NET Core Identity |
| Banco | SQL Server |
| Portal | React com TypeScript e Tailwind CSS, servido na mesma origem da API, com sessão em cookie `HttpOnly` (sem token no navegador) |
| Login social | Na primeira versão |
| Ambiente | Local, sem custo de nuvem |
| Repositórios | Um por sistema |
| Organizações | Modelo preparado para várias, começando com uma |
| Provedores sociais | Google, Microsoft e GitHub; vínculo com conta existente só após a pessoa entrar nela |
| Registro | Aberto com confirmação de e-mail; administradores por convite |
| Senha | Mínimo de 8 caracteres, com maiúscula, minúscula e caractere especial; senhas comuns bloqueadas |
| MFA | Obrigatório para administradores, opcional para os demais |
| Sessão | Access token de 10 minutos; refresh rotativo por até 7 dias |
| Exclusão de conta | Anonimização após 30 dias; auditoria guardada por 1 ano, sem dados pessoais |
| E-mail | Caixa de teste local (Mailpit), sem envio real |
| Cadastro | Base de pessoas da família; os dois sistemas se mantêm atualizados automaticamente por eventos |

### Estrutura de pastas prevista

```
src/
  Identity.Api            servidor OIDC e endpoints administrativos
  Identity.Web            portal e console (React e Tailwind)
  Identity.Application    casos de uso
  Identity.Domain         regras e entidades
  Identity.Infrastructure dados, e-mail, cache, chaves
  Identity.Contracts      contratos públicos (DTOs, eventos, escopos)
tests/
  Identity.UnitTests
  Identity.IntegrationTests
  Identity.E2E
docs/
  adr/                    uma decisão de arquitetura por arquivo
deploy/
  docker-compose.yml
```

## 4. Fases

Cada fase vira uma fila de tarefas pequenas (uma branch e um PR cada), passando por testes, revisão e segurança.

| Fase | Entrega | Pronto quando |
|---|---|---|
| F0 Fundação | Solução, CI, Docker Compose, ADRs, regras de branch no GitHub, política de segurança, modelo de ameaças inicial | Um comando sobe o ambiente e o CI roda build, testes e varredura de segredos |
| F1 Contas | Registro, confirmação de e-mail, login local e social, senha com Argon2id, bloqueio por tentativas, rate limit, recuperação de senha | Fluxo completo testado, sem enumeração de contas |
| F2 Protocolo | Authorization Code com PKCE, access token curto, refresh rotativo com detecção de reuso, JWKS com rotação de chaves, revogação e introspecção, client credentials | Um cliente de exemplo faz login e chama uma API protegida |
| F3 Autorização | Papéis, permissões, escopos por cliente, organizações, política de decisão e endpoint de checagem | Matriz de permissões testada, negação por padrão |
| F4 MFA | TOTP, códigos de recuperação, passkeys (WebAuthn), step-up para ações sensíveis | MFA obrigatório configurável por papel |
| F5 Frontend | Portal de login e consentimento, autoatendimento (senha, MFA, sessões), console de usuários, clientes, papéis | Responsivo, acessível (WCAG 2.2 AA) e testado ponta a ponta |
| F6 Auditoria | Registro imutável de eventos de acesso, painéis, alertas | Toda mudança de acesso rastreável a quem, quando e de onde |
| F7 Integração | Eventos por outbox, pacote cliente para os outros sistemas | O Cadastro (sistema 2) usa este sistema sem código especial |
| F8 Endurecimento | Revisão de segurança completa, backup e restauração testados, rotação de chaves ensaiada, LGPD | Checklist de produção fechado |

Ordem segura: F0 a F3 formam o mínimo utilizável pelo próximo sistema. F4 a F6 podem andar em paralelo depois disso.

## 5. Critérios gerais de pronto (valem para toda tarefa)

- Build, testes, formatação e varredura de segredos e dependências verdes.
- Casos negativos de segurança nos testes (acesso sem permissão, token vencido, reuso de refresh, entrada inválida).
- Sem dados pessoais em logs; segredos só em variáveis de ambiente ou cofre.
- Contrato OpenAPI atualizado quando a API muda.
- Revisão independente e revisão de segurança aprovadas antes do merge na `develop`.

## 6. Riscos principais

| Risco | Mitigação |
|---|---|
| Autenticação caseira com falha sutil | Usar bibliotecas maduras (Identity, OpenIddict), seguir OAuth 2.1 e OWASP ASVS, não inventar criptografia |
| Chaves de assinatura vazadas ou nunca rotacionadas | Rotação planejada, chaves fora do repositório, JWKS com sobreposição |
| Ponto único de falha para todos os sistemas | Tokens curtos validados localmente (sem chamar o servidor a cada requisição), health checks, plano de recuperação |
| Escopo crescer sem fim | Fases fechadas, uma tarefa por vez, decisões registradas em ADR |
