# Sistema_Autenticacao

Sistema unificado de autenticação e autorização (identidade e acesso), com frontend próprio de uso e administração. É o primeiro de uma família de sistemas corporativos reproduzidos para estudo, que conversam entre si: este emite a identidade e decide o acesso; os demais (cadastro, notificações, pedidos e outros) confiam nele.

## Estado

Fase 0: fundação. A solução .NET compila, testa e sobe localmente com verificação de saúde, HTTPS e verificação contínua; ainda não há contas nem login.

## Como rodar

Requisitos: SDK do .NET 10, Docker com Compose e PowerShell. Rode os comandos na raiz do repositório, na mesma janela.

1. Crie `deploy/.env` com uma senha local para o banco (o arquivo fica fora do Git; o modelo é `deploy/.env.example`):

   ```powershell
   if (-not (Test-Path deploy/.env)) { $nova = 'Sa-' + [guid]::NewGuid().ToString('N'); Set-Content deploy/.env "MSSQL_SA_PASSWORD=$nova" -Encoding ascii }
   ```

2. Suba o SQL Server (`127.0.0.1:14333`) e a caixa de e-mail de teste (`http://127.0.0.1:8025`, SMTP em `127.0.0.1:1025`):

   ```powershell
   docker compose -f deploy/docker-compose.yml up -d --wait
   ```

3. Crie o banco vazio:

   ```powershell
   docker compose -f deploy/docker-compose.yml exec sqlserver bash -c 'SQLCMDPASSWORD=$MSSQL_SA_PASSWORD /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -C -b -Q ''CREATE DATABASE SistemaAutenticacao'''
   ```

4. Guarde a string de conexão fora do repositório (`TrustServerCertificate` só serve para o ambiente local):

   ```powershell
   $senha = (Get-Content -Raw deploy/.env | ConvertFrom-StringData).MSSQL_SA_PASSWORD
   $conexao = "Server=127.0.0.1,14333;Database=SistemaAutenticacao;User ID=sa;Password=$senha;TrustServerCertificate=True"
   dotnet user-secrets set "ConnectionStrings:Identity" $conexao --project src/Identity.Api
   ```

   Fora do desenvolvimento, use a variável de ambiente `ConnectionStrings__Identity`.

5. Teste:

   ```powershell
   $env:ConnectionStrings__Identity = $conexao
   dotnet test SistemaAutenticacao.slnx
   ```

6. Confie no certificado de desenvolvimento (uma vez; o Windows pede confirmação) e suba a API:

   ```powershell
   dotnet dev-certs https --trust
   dotnet run --project src/Identity.Api
   ```

7. Confira `https://localhost:5443/health/live` (processo no ar) e `https://localhost:5443/health/ready` (banco acessível). `http://localhost:5080` redireciona para HTTPS.

Para encerrar: `docker compose -f deploy/docker-compose.yml down` (com `-v`, os dados do banco são apagados).

## Documentação

- [Plano de implementação](docs/plano.md): escopo, arquitetura proposta, fases e critérios de pronto.
- [Boas práticas e dicas](docs/dicas.md): o que considerar num sistema de identidade e acesso.
- [Roadmap de sistemas](docs/roadmap-sistemas.md): ordem de construção dos sistemas e como eles se integram.
- [Decisões de arquitetura](docs/adr/): uma decisão por arquivo, com o modelo de ameaças inicial.
- [Política de segurança](SECURITY.md): como relatar uma vulnerabilidade.

## Fluxo de branches

- `main`: estável, só recebe PR vindo da `develop` depois de testada.
- `develop`: integração. Toda tarefa sai dela e volta por pull request.
- Tarefas: `feature/`, `fix/`, `chore/`, `docs/`, seguidas de uma descrição curta em minúsculas com hífens.
- Commits convencionais: `feat(escopo): resumo`, `fix(escopo): resumo`.

## Licença

MIT.
