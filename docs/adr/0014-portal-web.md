# 0014. Portal web

Estado: aceita.

## Decisão

- Portal em `src/Identity.Web`: React, TypeScript estrito, Vite, Tailwind CSS e React Router, com componentes próprios, fontes do sistema e nenhum recurso de terceiros.
- Mesma origem. No desenvolvimento o Vite serve em HTTPS e encaminha só `/api` para `https://localhost:5443`; o certificado vem de arquivos fora do repositório, indicados por variável de ambiente.
- Nada de token no navegador: a sessão é o cookie da API. O código do link de e-mail sai do endereço assim que a página abre e fica só na memória; ele é descartado quando a API aceita ou recusa o link, e mantido quando a recusa é apenas da senha, porque a API não o consome nesse caso.
- Nenhuma repetição automática de pedido, salvo uma única vez quando o token antifalsificação é recusado.
- Versões exatas com `package-lock.json` e `ignore-scripts`. TypeScript fica na linha 6, a mais nova aceita pelo typescript-eslint. O `eslint-plugin-jsx-a11y` ainda declara o ESLint 9 e usa o 10 por `overrides`.
- Dependências de desenvolvimento além do núcleo: Vitest, jsdom e Testing Library para os testes; ESLint com typescript-eslint, react-hooks e jsx-a11y para a análise estática; Playwright e axe-core, em `tests/Identity.E2E`, para os fluxos e a acessibilidade.

## Consequências

- Quando a API passar a servir o portal, ela precisa enviar os cabeçalhos que hoje são do `vite preview`: `Content-Security-Policy`, `Referrer-Policy`, `X-Content-Type-Options` e `X-Frame-Options`.
- No desenvolvimento a política de conteúdo cobre só enquadramento, objetos, base e envio de formulários, porque o Vite injeta scripts e estilos na página.
- A origem do link de e-mail no perfil de desenvolvimento passa a ser a do portal (`https://localhost:5173`).
- Os testes de ponta a ponta não rodam no CI; dependem do Compose, da API e de um navegador instalado.
