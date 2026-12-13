# 0016. Chaves rotacionadas, serviços, revogação e introspecção

Estado: aceita.

## Decisão

- Com `Oidc:MasterKey`, chaves RSA de 3072 bits geradas pelo servidor, uma série para assinatura e outra para cifragem, guardadas em `auth.OidcKeys` com AES-256-GCM. O dado autenticado liga o material ao emissor, identificador, finalidade, geração, ativação e marca de emergência.
- Rotação a cada 90 dias, com publicação 7 dias antes da ativação e retenção de 8 dias depois da troca (refresh de 7 dias mais folga). Cada geração cria o par de assinatura e cifragem numa só transação, junto do marcador de provisionamento em `auth.OidcKeyState`; o marcador e o índice único garantem um só par novo entre instâncias. Com o marcador presente, par ausente ou incompleto responde 503 e só a rotação de emergência recria as chaves. Material retirado ou revogado é apagado.
- Cada requisição às rotas `/connect` existentes, à descoberta e ao JWKS confere o conjunto no banco. Chave mestra ausente ou errada, registro adulterado ou banco indisponível respondem 503; chaves existentes nunca são recriadas por falha de leitura. A descoberta e o JWKS, públicos, têm limite por endereço e no máximo 8 pedidos simultâneos por instância (503 no excedente).
- Com `Oidc:MasterKey`, cada requisição `/connect`, à descoberta e ao JWKS segura um bloqueio compartilhado no banco (`sp_getapplock`) até responder. A rotação de emergência pede o bloqueio exclusivo, espera os pedidos em andamento, invalida o que eles emitiram e só então confirma a troca; depois disso nenhuma resposta publica ou aceita a chave retirada.
- A validação aceita somente assinatura RS256 e, nos tokens cifrados, RSA-OAEP com A256CBC-HS512.
- O cache de entidades do OpenIddict fica desligado, para a revogação valer na hora em todas as instâncias.
- Sem `Oidc:MasterKey`, vale a configuração anterior por certificados.
- O access token continua cifrado. Diferente da validação local por JWKS prevista em `docs/plano.md`, recursos validam tokens em `/connect/introspect`. O JWKS publica só chaves de assinatura, usadas no ID token.
- Recurso é um cliente confidencial marcado como tal; a audiência do token é a lista de recursos do cadastro do cliente emissor, gravada na autorização e preservada no refresh. Parâmetros do pedido não a ampliam.
- A introspecção responde `{"active":false}` para tudo que não seja access token vigente destinado a quem pergunta. A resposta ativa traz `scope`, `client_id`, `aud`, `token_type`, `iss`, `iat`, `exp` e `sub`: o `client_id` em token de serviço e o identificador da pessoa (`PersonId`) em token de pessoa, só para o recurso destinatário. Nome e e-mail nunca são devolvidos.
- `client_credentials` só para cliente de serviço, com escopos próprios e token de 10 minutos, sem refresh nem ID token. O userinfo exige token de pessoa, marcado na emissão.
- Revogação só pelo cliente confidencial dono; token alheio ou desconhecido recebe o mesmo 200 sem efeito. Revogar o refresh revoga a autorização e os tokens dela numa só transação; em falha, nada muda e a resposta é `temporarily_unavailable`.
- Revogação e introspecção têm limite por endereço próprio, maior que o das rotas de pessoas, porque recursos consultam a cada requisição.

## Consequências

- Access tokens de pessoa emitidos antes desta versão continuam aceitos no userinfo: sem a marca, vale a autorização de login (mesmo `sub`, carimbo e hora de autenticação).
- Cada requisição `/connect` usa uma conexão a mais com o banco enquanto dura.
- O recurso destinatário identifica a pessoa pelo `sub` da introspecção, o mesmo do ID token e do userinfo.
- Clientes cadastrados antes não ganham permissão de revogação nem audiência.
- A emergência revoga tudo, porque não há como saber o que foi emitido com a chave comprometida.
- O consumidor do JWKS controla o próprio cache; a troca de emergência não o invalida.
