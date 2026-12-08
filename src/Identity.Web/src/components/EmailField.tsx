import { useId, type Ref } from 'react'
import { longestEmail } from '../feedback/email'
import { errorTextStyle, inputStyle } from './styles'

interface EmailFieldProps {
  ref: Ref<HTMLInputElement>
  value: string
  onChange: (value: string) => void
  autoComplete: 'email' | 'username'
  error: string | null
}

export function EmailField({ ref, value, onChange, autoComplete, error }: EmailFieldProps) {
  const id = useId()
  const errorId = `${id}-error`

  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block font-medium">
        E-mail
      </label>
      <input
        ref={ref}
        id={id}
        name="email"
        type="email"
        inputMode="email"
        autoCapitalize="none"
        spellCheck={false}
        maxLength={longestEmail}
        autoComplete={autoComplete}
        required
        value={value}
        onChange={(event) => {
          onChange(event.target.value)
        }}
        aria-invalid={error !== null}
        aria-describedby={error === null ? undefined : errorId}
        className={inputStyle}
      />
      {error !== null && (
        <p id={errorId} role="alert" className={errorTextStyle}>
          {error}
        </p>
      )}
    </div>
  )
}
