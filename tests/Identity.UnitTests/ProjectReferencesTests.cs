using System.Xml.Linq;

namespace Identity.UnitTests;

public sealed class ProjectReferencesTests
{
    [Theory]
    [InlineData("Identity.Domain", "")]
    [InlineData("Identity.Contracts", "")]
    [InlineData("Identity.Application", "Identity.Domain")]
    [InlineData("Identity.Infrastructure", "Identity.Application,Identity.Domain")]
    [InlineData("Identity.Api", "Identity.Application,Identity.Contracts,Identity.Infrastructure")]
    public void Project_ReferencesOnlyAllowedLayers(string project, string expected)
    {
        var file = Path.Combine(Repository.Root, "src", project, $"{project}.csproj");

        var references = XDocument.Load(file)
            .Descendants("ProjectReference")
            .Select(reference => reference.Attribute("Include")!.Value.Replace('\\', '/'))
            .Select(path => Path.GetFileNameWithoutExtension(path))
            .Order(StringComparer.Ordinal);

        Assert.Equal(expected.Split(',', StringSplitOptions.RemoveEmptyEntries), references);
    }
}
