# 0018. Segundo fator: TOTP, passkeys e recuperação

Estado: aceita.

## Decisão

- Depois da senha, quem precisa de segundo fator recebe um estado pendente no servidor, em cookie próprio (`__Host-mfa`, 10 minutos), que não vale como sessão nem para OIDC. A sessão completa nasce com identificador novo, na mesma transação que consome o estado.
- Enquanto não houver telas, o administrador sem fator entra com a senha apenas nesse estado restrito, para cadastrar e confirmar o primeiro fator.
- Precisa de segundo fator quem é administrador, tem fator ativo ou está em recuperação. A regra é lida a cada uso: sessões, códigos de autorização e refresh sem prova deixam de valer. `amr` traz só o que o servidor conferiu.
- TOTP segue a RFC 6238 (SHA-1, 6 dígitos, 30 segundos, um passo de folga), compatível com os aplicativos comuns. O segredo é cifrado com AES-GCM ligado à conta, com chave de configuração fora do banco. Um passo aceito não vale de novo.
- Passkeys usam o `IPasskeyHandler` do ASP.NET Identity, com RP ID e origem da origem pública, verificação da pessoa obrigatória e desafio de uso único.
- Códigos de recuperação: dez, de 80 bits, só o hash no banco, uso único.
- Erros de segundo fator contam no mesmo bloqueio da senha.
- Cada abertura de cadastro ou desafio tem um identificador opaco próprio, do qual o servidor guarda só o hash. A confirmação confere identificador, conta, sessão, finalidade, operação e validade antes de consumir o estado.
- A trilha usa uma correlação interna, diferente do identificador. Cada início tem um único desfecho final (aplicado ou recusado); uma prova recusada com a abertura ainda ativa é registrada à parte, como tentativa recusada.
- Encerrar sessão ou login pendente, redefinir a senha, mudar fatores, emitir nova recuperação e expurgar encerram os cadastros abertos e registram o desfecho.
- O bloqueio por endereço (429) em cadastro, confirmação, remoção, regeneração e uso da recuperação grava um início e uma recusa com correlação própria, só com ação, horário e resultado, sem endereço, conta ou dados do pedido. Cada recusa admitida tenta gravar uma única vez, sem repetição. Há um teto de 60 tentativas de gravação por janela de 1 minuto (`RateLimits:MfaThrottleAuditsPerMinute`), comum a todas as origens. O teto vale por instância e zera quando ela reinicia: com N instâncias, o máximo é N vezes o teto, com duas linhas por tentativa. Recusas acima do teto são descartadas, sem fila. Teto esgotado ou trilha indisponível não mudam o 429, e a operação continua barrada; a falha de gravação vai para o log só com ação e tipo do erro.
- Interrupção ou erro na autenticação, na leitura do corpo ou na identificação de quem chama, em cadastro e uso da recuperação, grava um início e uma recusa, sem encerrar aberturas. A recusa do uso da recuperação só é associada à emissão quando o estado provisório é de recuperação, está válido, confere com a versão das credenciais e com a emissão vigente, ainda não consumida nem vencida; sem essa confirmação, o par fica sem vínculo. Cada gravação da trilha tem prazo próprio de 5 segundos, independente do cancelamento do pedido. Fora do bloqueio por endereço, a recusa antecipada que falha é repetida uma vez, dentro do mesmo prazo, com os mesmos identificadores, e um lote já confirmado não é gravado de novo.
- Perda de todos os fatores: comando no servidor, depois de conferida a identidade. Autorização de uso único por 30 minutos, com auditoria e revogação de tudo da conta.

## Consequências

- Quem obtém a senha de um administrador ainda sem fator pode cadastrar o próprio. Cadastrar o fator logo após o convite fecha essa janela.
- Trocar a chave de cifragem exige recadastrar o TOTP; a rotação não é automática.
- A auditoria (`audit.MfaAuditEvents`) guarda evento, horário, resultado e correlação, sem dados da pessoa. Uma recusa sem abertura reconhecida grava um início e um desfecho próprios.
