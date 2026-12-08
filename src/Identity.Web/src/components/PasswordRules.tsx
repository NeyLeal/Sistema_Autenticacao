const rules = [
  'De 8 a 128 caracteres',
  'Uma letra maiúscula',
  'Uma letra minúscula',
  'Um caractere especial, como ! ? # ou espaço',
  'Não pode ser uma senha muito comum',
]

export function PasswordRules() {
  return (
    <>
      <p>A senha precisa ter:</p>
      <ul className="list-disc pl-5">
        {rules.map((rule) => (
          <li key={rule}>{rule}</li>
        ))}
      </ul>
    </>
  )
}
