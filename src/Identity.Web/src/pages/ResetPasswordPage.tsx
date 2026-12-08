import { resetPassword } from '../api/accounts'
import { TokenPasswordPage } from './TokenPasswordPage'

export function ResetPasswordPage() {
  return (
    <TokenPasswordPage
      title="Redefinir senha"
      introduction="Escolha a senha nova. As sessões abertas serão encerradas."
      submitLabel="Redefinir senha"
      successNotice="passwordReset"
      newLinkPath="/esqueci-senha"
      send={resetPassword}
    />
  )
}
