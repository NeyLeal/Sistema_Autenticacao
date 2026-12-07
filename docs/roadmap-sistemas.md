# Roadmap de sistemas

Ordem proposta para construir os sistemas da família, um depois do outro. Cada sistema é um repositório próprio, com banco próprio, e conversa com os demais só por contrato (API e eventos). Todos os sistemas da lista fazem parte do plano; Autenticação e Cadastro vêm primeiro.

## Regras de convivência

1. **Um banco por sistema.** Ninguém lê a tabela de outro; só API ou evento.
2. **Identidade única.** Toda API valida token emitido pelo sistema de Autenticação e Autorização. Sistema chama sistema com client credentials.
3. **Dono do dado.** Cada informação tem um sistema dono (pessoa e organização: Cadastro; credenciais e acesso: Autenticação; produto: Catálogo). Os outros guardam só o identificador e, no máximo, uma cópia de leitura atualizada por evento.
4. **Contrato primeiro.** OpenAPI e esquema de eventos escritos antes do código, versionados e testados (teste de contrato entre quem produz e quem consome).
5. **Eventos idempotentes.** Mensagem repetida não pode duplicar efeito; usar chave de idempotência e outbox.
6. **Rastreabilidade.** Correlation ID em toda chamada e evento, auditoria em cada sistema.
7. **Pacote comum pequeno.** Só contratos e o cliente de autenticação são compartilhados; regra de negócio nunca.

## Sequência

| # | Sistema | Responsabilidade | Depende de | Entrega mínima |
|---|---|---|---|---|
| 1 | **Autenticação e Autorização** | Identidade, login, tokens, papéis, permissões, organizações | nada | Fases F0 a F3 do [plano](plano.md) |
| 2 | **Cadastro unificado** | Pessoas físicas e jurídicas, documentos, contatos, endereços, vínculos entre pessoas, deduplicação, histórico | 1 | CRUD de pessoa com validação de documento e evento `pessoa.criada` |
| 3 | **Notificações** | E-mail, SMS e push com modelos, fila, tentativas, preferências e opt-out | 1, 2 | Envio por evento, usado pela Autenticação para confirmar e-mail |
| 4 | **Auditoria e logs centrais** | Coleta de eventos de auditoria de todos os sistemas, busca e retenção | 1 | Painel de "quem fez o quê" entre sistemas |
| 5 | **Gateway e BFF** | Entrada única, roteamento, limites, agregação de chamadas para o frontend | 1 | Todos os sistemas atrás de um endereço |
| 6 | **Catálogo** | Produtos e serviços, categorias, preços base, atributos | 1, 2 | CRUD com versionamento de preço |
| 7 | **Estoque** | Saldo por depósito, movimentações, reservas | 6 | Reserva e baixa por evento |
| 8 | **Pedidos e vendas** | Carrinho, pedido, ciclo de vida, regras de preço e desconto | 2, 6, 7 | Pedido de ponta a ponta com reserva de estoque |
| 9 | **Pagamentos e financeiro** | Contas a receber e a pagar, conciliação, integração com meio de pagamento simulado | 2, 8 | Pagamento de pedido e baixa financeira |
| 10 | **Faturamento e fiscal** | Notas e documentos fiscais (simulados), impostos básicos | 2, 8, 9 | Nota gerada a partir do pedido pago |
| 11 | **Documentos e arquivos** | Armazenamento, versionamento, assinatura de acesso por link | 1 | Upload e download com permissão |
| 12 | **Workflow e aprovações** | Fluxos configuráveis e etapas de aprovação | 1, 3 | Aprovação de pedido acima de um valor |
| 13 | **Relatórios e BI** | Visões de leitura consolidadas, painéis | todos | Painel de vendas e financeiro |
| 14 | **RH e folha (opcional)** | Colaboradores, cargos, ponto, férias | 1, 2, 3 | Cadastro de colaborador ligado à identidade |

Os sistemas 3, 4 e 5 podem ser construídos em paralelo ao 2, porque dependem só da identidade. A partir do 6 a ordem segue a cadeia de negócio (catálogo, estoque, pedido, pagamento, fiscal).

## Como os sistemas conversam

```mermaid
flowchart LR
    U[Usuário] --> GW[Gateway e BFF]
    GW --> AUTH[1 Autenticação e Autorização]
    GW --> CAD[2 Cadastro]
    GW --> PED[8 Pedidos]
    AUTH -- eventos de acesso --> AUD[4 Auditoria]
    AUTH -- confirmação de e-mail --> NOT[3 Notificações]
    CAD -- pessoa.criada --> AUTH
    CAD -- pessoa.criada --> PED
    PED -- reserva --> EST[7 Estoque]
    PED -- pedido.pago --> FIN[9 Financeiro]
    FIN --> FIS[10 Fiscal]
```

- **Síncrono (API):** consultas e comandos que precisam de resposta na hora, sempre com token e escopo.
- **Assíncrono (eventos):** o que pode acontecer depois (pessoa criada, pedido pago, usuário desativado), via outbox e broker.

## Vínculo entre Autenticação e Cadastro

- O Cadastro é dono da pessoa. A Autenticação guarda um identificador de pessoa opaco, não o CPF.
- Pessoa criada no Cadastro pode gerar um convite de acesso; usuário criado na Autenticação aponta para a pessoa.
- Desativar a pessoa no Cadastro dispara evento que desativa o acesso; desativar o acesso não apaga a pessoa.
- A sincronização é automática nos dois sentidos: o Cadastro publica criação, alteração, desativação e exclusão de pessoa; a Autenticação publica criação, alteração, desativação e exclusão de conta. Cada um atualiza sua cópia sem alterar o dado de que o outro é dono.
- Até o Cadastro existir, a Autenticação já nasce com o identificador de pessoa e os eventos de conta.

## Antes de começar cada sistema

1. Escrever o escopo e o contrato (OpenAPI e eventos) em `docs/`.
2. Definir o dono de cada dado e os eventos que publica e consome.
3. Modelo de ameaças curto se tocar dados pessoais, dinheiro ou acesso.
4. Fila de tarefas pequenas (uma branch e um PR cada) com os critérios de aceite.
