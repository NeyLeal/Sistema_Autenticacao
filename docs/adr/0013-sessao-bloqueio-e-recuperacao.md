# 0013. Sessão, bloqueio e recuperação de senha

Estado: aceita.

## Decisão

- Sessão no servidor. O cookie `__Host-sessao` (HttpOnly, Secure, SameSite=Lax) leva só um segredo aleatório de 32 bytes, protegido pelo Data Protection; o banco guarda o SHA-256 dele. Vale 1 hora sem uso e 24 horas no total, conferidas no banco a cada requisição, junto com o estado da conta e o vínculo de administrador.
- Toda rota exige sessão, a menos que declare acesso anônimo. Rota que não existe responde 401 para quem não entrou.
- Entrar e sair exigem token antifalsificação no cabeçalho `X-CSRF-TOKEN`. Não há CORS: o portal é servido na mesma origem.
- Toda recusa de entrada responde o mesmo 401 depois de um cálculo de senha, inclusive para e-mail desconhecido. A tentativa é contada antes do cálculo, em uma única atualização condicional.
- Cinco falhas seguidas bloqueiam a conta por 15 minutos. O bloqueio só impede entradas novas; as sessões já abertas continuam valendo.
- A recuperação responde sempre 202 e trabalha depois da resposta. Só conta ativa recebe link; o código vale 30 minutos, um por conta, e o banco guarda o SHA-256.
- Redefinir a senha troca o hash, encerra as sessões, tira o bloqueio, apaga o código na mesma transação e avisa por e-mail.
- As chaves do Data Protection ficam em pasta fora do repositório, cifradas com DPAPI no Windows.

## Consequências

- Quem conhece um e-mail pode impedir novas entradas na conta por 15 minutos, sem derrubar quem já entrou; o risco foi aceito.
- Um cookie roubado continua valendo durante o bloqueio; o risco foi aceito. Diante de suspeita, redefina a senha, que encerra todas as sessões.
- Administrador entra sem segundo fator até o MFA existir.
- Fora do Windows, as chaves ficam sem cifra na pasta; antes de publicar em Linux, escolher a proteção.
- Com mais de uma instância, a pasta de chaves precisa ser compartilhada.
