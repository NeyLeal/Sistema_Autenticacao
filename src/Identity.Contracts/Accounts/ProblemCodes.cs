namespace Identity.Contracts.Accounts;

public static class ProblemCodes
{
    public const string Extension = "codigos";
    public const string InvalidBody = "corpo_invalido";
    public const string InvalidEmail = "email_invalido";
    public const string InvalidLink = "link_invalido_ou_vencido";
    public const string PasswordRequired = "senha_obrigatoria";
    public const string PasswordMalformed = "senha_mal_formada";
    public const string PasswordTooShort = "senha_curta";
    public const string PasswordTooLong = "senha_longa";
    public const string PasswordMissingUppercase = "senha_sem_maiuscula";
    public const string PasswordMissingLowercase = "senha_sem_minuscula";
    public const string PasswordMissingSpecialCharacter = "senha_sem_caractere_especial";
    public const string PasswordTooCommon = "senha_comum";
    public const string PasswordRejected = "senha_recusada";
    public const string TooManyRequests = "muitos_pedidos";
    public const string Busy = "servico_ocupado";
    public const string InvalidCredentials = "credenciais_invalidas";
    public const string InvalidAntiforgery = "antifalsificacao_invalida";
    public const string ReauthenticationRequired = "reautenticacao_necessaria";
    public const string FactorAlreadyEnrolled = "fator_ja_cadastrado";
    public const string LastFactor = "ultimo_fator";
    public const string PasskeyRejected = "passkey_recusada";
    public const string SecondFactorUnavailable = "segundo_fator_indisponivel";
}
