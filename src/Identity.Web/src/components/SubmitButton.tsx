import { primaryButtonStyle } from './styles'

interface SubmitButtonProps {
  label: string
  pending: boolean
  remainingSeconds: number
  type?: 'submit' | 'button'
  onClick?: () => void
}

function buttonText({ label, pending, remainingSeconds }: SubmitButtonProps): string {
  if (pending) {
    return 'Enviando…'
  }

  return remainingSeconds > 0 ? `Aguarde ${remainingSeconds} s` : label
}

export function SubmitButton(props: SubmitButtonProps) {
  const { pending, remainingSeconds, type = 'submit', onClick } = props

  return (
    <button
      type={type}
      onClick={onClick}
      aria-disabled={pending || remainingSeconds > 0}
      aria-busy={pending}
      className={primaryButtonStyle}
    >
      {pending && (
        <span
          aria-hidden="true"
          className="size-4 rounded-full border-2 border-white border-t-transparent motion-safe:animate-spin"
        />
      )}
      {buttonText(props)}
    </button>
  )
}
