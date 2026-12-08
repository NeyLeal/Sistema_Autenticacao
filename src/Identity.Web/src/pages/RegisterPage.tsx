import { requestRegistration } from '../api/accounts'
import { EmailRequestPage } from './EmailRequestPage'

export function RegisterPage() {
  return (
    <EmailRequestPage
      key="register"
      title="Criar conta"
      introduction="Informe seu e-mail. Você receberá um link para definir a senha."
      submitLabel="Criar conta"
      send={requestRegistration}
    />
  )
}
