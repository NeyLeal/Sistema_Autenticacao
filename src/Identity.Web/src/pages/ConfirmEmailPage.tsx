import { confirmAccount } from '../api/accounts'
import { TokenPasswordPage } from './TokenPasswordPage'

export function ConfirmEmailPage() {
  return (
    <TokenPasswordPage
      title="Confirmar e-mail"
      introduction="Defina uma senha para ativar sua conta."
      submitLabel="Ativar conta"
      successNotice="accountConfirmed"
      newLinkPath="/registro"
      send={confirmAccount}
    />
  )
}
