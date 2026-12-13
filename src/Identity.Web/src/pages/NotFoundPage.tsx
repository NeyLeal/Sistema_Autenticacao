import { Link } from 'react-router'
import { PageHeading } from '../components/PageHeading'
import { linkStyle } from '../components/styles'

export function NotFoundPage() {
  return (
    <>
      <PageHeading title="Página não encontrada">O endereço acessado não existe.</PageHeading>
      <Link to="/" className={linkStyle}>
        Ir para o início
      </Link>
    </>
  )
}
