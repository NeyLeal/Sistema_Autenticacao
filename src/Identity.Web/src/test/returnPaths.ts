export const authorizationPath =
  '/connect/authorize?client_id=marcador&redirect_uri=https%3A%2F%2Fcliente.exemplo.test%2Fvolta%3Fa%3D1%26b%3D2&state=a%2Bb%26c%3Dd%23e&scope=openid%20email'

export const authorizationEntry = `/entrar?retorno=${encodeURIComponent(authorizationPath)}`

export const replacementPath = `${authorizationPath}&nome=\uFFFD`

export const replacementEntry = `/entrar?retorno=${encodeURIComponent(replacementPath)}`

export const invalidBytesEntry = `${authorizationEntry}%FF`

export const malformedAuthorizationEntry = `/entrar?retorno=${encodeURIComponent(`${authorizationPath}&x=%E0%A4%A`)}`
