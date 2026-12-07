# 0012. Registro, confirmação de e-mail e convite

Estado: aceita.

## Decisão

- O registro recebe só o e-mail e responde sempre 202 com o mesmo corpo. Consulta, gravação e envio acontecem depois da resposta, em uma fila em memória limitada, para que o tempo de resposta não revele quem tem conta.
- Nenhuma conta existe antes da confirmação. O pedido pendente guarda o e-mail, o tipo (registro ou convite), o SHA-256 do código, a criação e a validade, e é apagado ao ser usado ou ao vencer.
- O código tem 32 bytes aleatórios e vai só no fragmento do link. A origem do link vem de configuração, nunca da requisição.
- A senha é definida na confirmação. O consumo do pedido e a criação da conta acontecem na mesma transação.
- Administrador nasce só do aceite de um convite, emitido por comando no servidor. Um pedido de registro nunca substitui um convite pendente.
- Limites em memória por endereço (IPv6 por /64) e por destinatário, com número máximo de entradas; o limite por destinatário só suprime o envio. Cálculos de senha simultâneos são limitados e o excesso recebe 503.
- E-mail por SMTP com MailKit; fora do desenvolvimento, só com TLS.

## Consequências

- Mensagens na fila se perdem se o processo reiniciar; basta pedir o registro de novo.
- Os limites valem por instância. Com mais de uma instância, ou atrás de proxy, será preciso compartilhar os contadores e configurar os proxies confiáveis.
