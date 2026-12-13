import { useId, type ReactNode, type Ref } from 'react'
import { useFocusedFieldAnnouncement } from '../hooks/useFocusedFieldAnnouncement'
import { FieldAnnouncement } from './FieldAnnouncement'
import { errorTextStyle, focusRing, inputStyle } from './styles'

interface PasswordFieldProps {
  ref: Ref<HTMLInputElement>
  label: string
  value: string
  onChange: (value: string) => void
  autoComplete: 'current-password' | 'new-password'
  visible: boolean
  onToggle: () => void
  errors: readonly string[]
  attempt: object
  hint?: ReactNode
}

export function PasswordField(props: PasswordFieldProps) {
  const { ref, label, value, onChange, autoComplete, visible, onToggle, errors, attempt, hint } = props
  const id = useId()
  const errorId = `${id}-error`
  const hintId = `${id}-hint`
  const invalid = errors.length > 0
  const announcementRef = useFocusedFieldAnnouncement(id, errors.join(' '), attempt)
  const describedBy = [invalid ? errorId : null, hint === undefined ? null : hintId].filter(Boolean).join(' ')

  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block font-medium">
        {label}
      </label>
      <div className="flex gap-2">
        <input
          ref={ref}
          id={id}
          name="senha"
          type={visible ? 'text' : 'password'}
          autoCapitalize="none"
          spellCheck={false}
          autoComplete={autoComplete}
          required
          value={value}
          onChange={(event) => {
            onChange(event.target.value)
          }}
          aria-invalid={invalid}
          aria-describedby={describedBy || undefined}
          className={inputStyle}
        />
        <button
          type="button"
          onClick={onToggle}
          aria-controls={id}
          aria-label={visible ? 'Ocultar senha' : 'Mostrar senha'}
          className={`min-h-11 shrink-0 rounded-lg border border-slate-500 px-3 text-sm font-medium ${focusRing}`}
        >
          {visible ? 'Ocultar' : 'Mostrar'}
        </button>
      </div>
      {invalid && (
        <ul id={errorId} className={errorTextStyle}>
          {errors.map((error) => (
            <li key={error}>{error}</li>
          ))}
        </ul>
      )}
      <FieldAnnouncement ref={announcementRef} />
      {hint !== undefined && (
        <div id={hintId} className="pt-1 text-sm text-slate-700 dark:text-slate-300">
          {hint}
        </div>
      )}
    </div>
  )
}
