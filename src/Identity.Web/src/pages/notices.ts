const notices = {
  accountConfirmed: 'Senha definida. Sua conta está pronta, entre para continuar.',
  passwordReset: 'Senha redefinida. Entre com a senha nova.',
  signedOut: 'Você saiu da sua conta.',
}

export type NoticeKey = keyof typeof notices

function isNoticeKey(key: unknown): key is NoticeKey {
  return typeof key === 'string' && Object.hasOwn(notices, key)
}

export function noticeFrom(state: unknown): string | null {
  if (typeof state !== 'object' || state === null || !('notice' in state)) {
    return null
  }

  return isNoticeKey(state.notice) ? notices[state.notice] : null
}
