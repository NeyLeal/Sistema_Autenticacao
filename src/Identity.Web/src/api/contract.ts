export interface EmailRequest {
  email: string
}

export interface TokenPasswordRequest {
  token: string
  senha: string
}

export interface SignInRequest {
  email: string
  senha: string
}

export interface AcceptedResponse {
  mensagem: string
}

export interface SessionResponse {
  email: string
  administrador: boolean
}

export interface AntiforgeryResponse {
  token: string
}

export type ProblemCode =
  | 'corpo_invalido'
  | 'email_invalido'
  | 'link_invalido_ou_vencido'
  | 'senha_obrigatoria'
  | 'senha_mal_formada'
  | 'senha_curta'
  | 'senha_longa'
  | 'senha_sem_maiuscula'
  | 'senha_sem_minuscula'
  | 'senha_sem_caractere_especial'
  | 'senha_comum'
  | 'senha_recusada'
  | 'muitos_pedidos'
  | 'servico_ocupado'
  | 'credenciais_invalidas'
  | 'antifalsificacao_invalida'
