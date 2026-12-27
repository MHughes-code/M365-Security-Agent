using Microsoft.Extensions.Configuration;
using SecurityAgent.Config;
using Xunit;

namespace SecurityAgent.Tests;

public class AgentConfigurationBindingTests
{
    [Theory]
    [InlineData("", null)]
    [InlineData("0.1", 0.1f)]
    public void TemperatureBindsFromConfiguration(string value, float? expected)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AgentConfiguration:Temperature"] = value
            })
            .Build();
        var settings = new AgentConfiguration();

        configuration.GetSection("AgentConfiguration").Bind(settings);

        Assert.Equal(expected, settings.Temperature);
    }
}
