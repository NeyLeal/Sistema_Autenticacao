# Sistema_Autenticacao

Sistema unificado de autenticação e autorização (identidade e acesso), com frontend próprio de uso e administração. É o primeiro de uma família de sistemas corporativos reproduzidos para estudo, que conversam entre si: este emite a identidade e decide o acesso; os demais (cadastro, notificações, pedidos e outros) confiam nele.

## Estado

Fase 0: fundação. A solução .NET compila, testa e sobe localmente com verificação de saúde; ainda não há contas nem login.

## Como rodar

Requisitos: SDK do .NET 10 e SQL Server local com autenticação integrada do Windows.

1. Crie o banco vazio:

   ```powershell
   sqlcmd -S localhost -E -C -Q "CREATE DATABASE SistemaAutenticacao"
   ```

2. Guarde a string de conexão fora do repositório (`TrustServerCertificate` só serve para o ambiente local):

   ```powershell
   dotnet user-secrets set "ConnectionStrings:Identity" "Server=localhost;Database=SistemaAutenticacao;Integrated Security=True;TrustServerCertificate=True" --project src/Identity.Api
   ```

   Fora do desenvolvimento, use a variável de ambiente `ConnectionStrings__Identity`.

3. Teste e suba a API:

   ```powershell
   dotnet test SistemaAutenticacao.slnx
   dotnet run --project src/Identity.Api
   ```

4. Confira `http://localhost:5080/health/live` (processo no ar) e `http://localhost:5080/health/ready` (banco acessível).

## Documentação

- [Plano de implementação](docs/plano.md): escopo, arquitetura proposta, fases e critérios de pronto.
- [Boas práticas e dicas](docs/dicas.md): o que considerar num sistema de identidade e acesso.
- [Roadmap de sistemas](docs/roadmap-sistemas.md): ordem de construção dos sistemas e como eles se integram.

## Fluxo de branches

- `main`: estável, só recebe PR vindo da `develop` depois de testada.
- `develop`: integração. Toda tarefa sai dela e volta por pull request.
- Tarefas: `feature/`, `fix/`, `chore/`, `docs/`, seguidas de uma descrição curta em minúsculas com hífens.
- Commits convencionais: `feat(escopo): resumo`, `fix(escopo): resumo`.

## Licença

MIT.
