using Identity.Application.Email;

namespace Identity.Application.Registrations;

public sealed class AccountMessages(Uri publicOrigin)
{
    public const string ConfirmationPath = "/confirmar-email#token=";
    public const string PasswordResetPath = "/redefinir-senha#token=";

    public EmailMessage Confirmation(string recipient, string token) => new(
        recipient,
        "Confirme seu e-mail",
        $"""
        Recebemos um pedido de cadastro para este e-mail.

        Para confirmar e definir sua senha, abra o link abaixo em até 24 horas:

        {Link(ConfirmationPath, token)}

        Se você não fez o pedido, ignore esta mensagem.
        """);

    public EmailMessage Invitation(string recipient, string token) => new(
        recipient,
        "Convite de administrador",
        $"""
        Você recebeu um convite para ser administrador.

        Para aceitar e definir sua senha, abra o link abaixo em até 72 horas:

        {Link(ConfirmationPath, token)}

        Se você não esperava o convite, ignore esta mensagem.
        """);

    public static EmailMessage ExistingAccount(string recipient) => new(
        recipient,
        "Pedido de cadastro para um e-mail já usado",
        """
        Recebemos um pedido de cadastro para este e-mail, que já tem uma conta.

        Nada foi alterado. Se você não fez o pedido, ignore esta mensagem.
        """);

    public EmailMessage PasswordReset(string recipient, string token) => new(
        recipient,
        "Redefinição de senha",
        $"""
        Recebemos um pedido para redefinir a senha desta conta.

        Para escolher uma senha nova, abra o link abaixo em até 30 minutos:

        {Link(PasswordResetPath, token)}

        Se você não fez o pedido, ignore esta mensagem. A senha atual continua valendo.
        """);

    public static EmailMessage PasswordChanged(string recipient) => new(
        recipient,
        "Sua senha foi alterada",
        """
        A senha da sua conta foi alterada e as sessões abertas foram encerradas.

        Se não foi você, peça a recuperação de senha na tela de entrada e proteja o seu e-mail.
        """);

    private string Link(string path, string token) => $"{publicOrigin.GetLeftPart(UriPartial.Authority)}{path}{token}";
}
