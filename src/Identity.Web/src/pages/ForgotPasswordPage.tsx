import { requestRecovery } from '../api/accounts'
import { EmailRequestPage } from './EmailRequestPage'

export function ForgotPasswordPage() {
  return (
    <EmailRequestPage
      key="recovery"
      title="Esqueci a senha"
      introduction="Informe seu e-mail para receber um link de redefinição."
      submitLabel="Enviar link"
      send={requestRecovery}
    />
  )
}
