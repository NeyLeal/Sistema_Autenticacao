# 0010. Modelo de ameaças inicial

Estado: aceita para a fase 0. Deve ser revisto antes de cada fase de risco alto.

## Ativos

Código das branches `develop` e `main`, credenciais do ambiente local e da verificação contínua, logs públicos da verificação contínua e a confiança do cliente no HTTPS da API.

## Pontos de entrada

Pull requests de qualquer pessoa, dependências de terceiros, portas do ambiente local e requisições à API.

## Ameaças e mitigações

| STRIDE | Ameaça | Mitigação |
|---|---|---|
| Elevação | Pull request usa a verificação contínua para escrever no repositório | Token só de leitura, sem segredos do repositório |
| Adulteração | Dependência trocada ou vulnerável | Versões fixas, actions por commit, soma conferida e auditoria de pacotes |
| Divulgação | Credencial publicada no repositório ou em log | Segredos fora do Git, mascaramento e varredura |
| Divulgação | Banco ou caixa de e-mail acessíveis pela rede | Portas publicadas só em `127.0.0.1` |
| Falsificação | Host forjado ou rebaixamento para HTTP | Lista de hosts aceitos, redirecionamento e HSTS |
| Divulgação | Erro expõe detalhes internos | Resposta padronizada e cabeçalhos de segurança |
| Negação de serviço | Execução presa na verificação contínua | Tempo limite por job |

## Riscos em aberto

- Não há limite de requisições; entra com as contas.
- A aplicação usa o administrador do banco no ambiente local; um acesso de menor privilégio entra com as contas.
