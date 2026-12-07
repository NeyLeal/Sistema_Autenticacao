using Identity.Application.Email;

namespace Identity.Application.Registrations;

public sealed class AccountMessages(Uri publicOrigin)
{
    public const string ConfirmationPath = "/confirmar-email#token=";

    public EmailMessage Confirmation(string recipient, string token) => new(
        recipient,
        "Confirme seu e-mail",
        $"""
        Recebemos um pedido de cadastro para este e-mail.

        Para confirmar e definir sua senha, abra o link abaixo em até 24 horas:

        {Link(token)}

        Se você não fez o pedido, ignore esta mensagem.
        """);

    public EmailMessage Invitation(string recipient, string token) => new(
        recipient,
        "Convite de administrador",
        $"""
        Você recebeu um convite para ser administrador.

        Para aceitar e definir sua senha, abra o link abaixo em até 72 horas:

        {Link(token)}

        Se você não esperava o convite, ignore esta mensagem.
        """);

    public static EmailMessage ExistingAccount(string recipient) => new(
        recipient,
        "Pedido de cadastro para um e-mail já usado",
        """
        Recebemos um pedido de cadastro para este e-mail, que já tem uma conta.

        Nada foi alterado. Se você não fez o pedido, ignore esta mensagem.
        """);

    private string Link(string token) => $"{publicOrigin.GetLeftPart(UriPartial.Authority)}{ConfirmationPath}{token}";
}
