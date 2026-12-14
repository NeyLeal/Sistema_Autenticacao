# 0017. Autorização por papéis e permissões

Estado: aceita.

## Decisão

- Papéis e permissões pertencem a um recurso (cliente confidencial marcado como tal). Chaves estrangeiras compostas impedem ligar papel de um recurso a permissão de outro. A atribuição é feita ao vínculo da conta com a organização.
- A administração é por comando no servidor (`gerir-autorizacao`); não há API administrativa. Administrador da organização não recebe permissões nas aplicações por isso.
- O escopo `roles` só vale para cliente liberado por comando. `roles` e `permissions` não são gravados em token: userinfo e introspecção os leem do banco a cada consulta, só do recurso de destino. Com mais de um destino no userinfo, ou pessoa em mais de uma organização, as claims são omitidas.
- `POST /api/v1/autorizacao/decisao` responde só `permitido`, apenas ao recurso autenticado por credencial própria (Basic) e apenas sobre ele. Toda negativa tem a mesma resposta. Só pessoas recebem permissão: um `sub` igual ao identificador de um cliente cadastrado é ambíguo e é negado; serviços não têm concessão. Sem `organizacao`, permite somente se a pessoa tiver um único vínculo.
- Conta desativada, pendente, bloqueada, sem e-mail confirmado ou sem vínculo não recebe nada. Falha de leitura nunca concede: decisão, introspecção e userinfo respondem 503.
- Cada alteração grava um evento em `audit.AccessAuditEvents` na mesma transação, sem e-mail, `sub` nem identificador da pessoa. A conta da aplicação não altera nem apaga eventos; o expurgo dos que passaram de um ano é feito por um procedimento do banco, sem parâmetros.

## Consequências

- Revogar um papel ou uma permissão vale na próxima consulta, em todas as instâncias; recursos que guardam a resposta em cache assumem o atraso.
- A auditoria registra o que mudou e quando, não a pessoa que recebeu o papel.
- As negativas da decisão passam pela mesma consulta. Um teste compara a resposta inteira e a mediana do tempo de cada motivo, com folga larga, para acusar só diferenças grosseiras.
- Banco já existente precisa rodar de novo `deploy/sql/criar-banco.sh` (passo 3 do README), que valida os valores antes de executar o SQL, e só então aplicar a migração.
