# Sistema_Autenticacao

Sistema unificado de autenticação e autorização (identidade e acesso), com frontend próprio de uso e administração. É o primeiro de uma família de sistemas corporativos reproduzidos para estudo, que conversam entre si: este emite a identidade e decide o acesso; os demais (cadastro, notificações, pedidos e outros) confiam nele.

## Estado

Fase 0: planejamento. Ainda não há código.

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
