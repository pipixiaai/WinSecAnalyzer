using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Runtime.Versioning;

namespace WinSecAnalyzer.Services;

/// <summary>
/// 通用 AI Chat 服务 — 支持 DeepSeek / 小米 MiMo 等多模型后端
/// </summary>
[SupportedOSPlatform("windows")]
public class AiChatService
{
    private readonly HttpClient _http;

    public AiChatService()
    {
        _http = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
    }

    /// <summary>预定义的 AI 提供商配置</summary>
    public static readonly AiProvider[] Providers =
    {
        new()
        {
            Name = "DeepSeek",
            BaseUrl = "https://api.deepseek.com/v1/chat/completions",
            DefaultModel = "deepseek-chat",
            DefaultApiKey = "sk-0e196bbe16fe4e30a5bf89513bbe271d",
            AuthHeaderName = "Authorization",
            AuthHeaderPrefix = "Bearer ",
            ExtraBodyFields = null,
            Description = "DeepSeek V4 — 高性价比通用模型"
        },
        new()
        {
            Name = "小米 MiMo",
            BaseUrl = "https://api.xiaomimimo.com/v1/chat/completions",
            DefaultModel = "mimo-v2-flash",
            DefaultApiKey = "",
            AuthHeaderName = "api-key",
            AuthHeaderPrefix = "",
            ExtraBodyFields = new Dictionary<string, object>
            {
                ["thinking"] = new { type = "disabled" }
            },
            Description = "小米 MiMo V2 — 百万 Token 免费计划"
        }
    };

    /// <summary>
    /// 调用 AI Chat API 生成回复。
    /// </summary>
    public async Task<string> ChatAsync(
        AiProvider provider, string apiKey, string? model,
        string systemPrompt, string userMessage,
        IProgress<string>? progress = null)
    {
        var modelName = string.IsNullOrWhiteSpace(model) ? provider.DefaultModel : model;

        var messages = new List<object>
        {
            new { role = "system", content = systemPrompt },
            new { role = "user", content = userMessage }
        };

        var bodyDict = new Dictionary<string, object>
        {
            ["model"] = modelName,
            ["messages"] = messages,
            ["temperature"] = 0.3,
            ["max_tokens"] = 4096,
            ["stream"] = false
        };

        // 合并提供商自定义字段（如 MiMo 的 thinking: disabled）
        if (provider.ExtraBodyFields != null)
        {
            foreach (var kv in provider.ExtraBodyFields)
                bodyDict[kv.Key] = kv.Value;
        }

        var json = JsonSerializer.Serialize(bodyDict);
        var request = new HttpRequestMessage(HttpMethod.Post, provider.BaseUrl)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        request.Headers.Add(provider.AuthHeaderName,
            provider.AuthHeaderPrefix + apiKey);

        progress?.Report($"正在调用 {provider.Name} ({modelName})...");
        var response = await _http.SendAsync(request);

        if (!response.IsSuccessStatusCode)
        {
            var error = await response.Content.ReadAsStringAsync();
            throw new Exception($"{provider.Name} API 错误 ({(int)response.StatusCode}): {error}");
        }

        var resultJson = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(resultJson);
        var content = doc.RootElement
            .GetProperty("choices")[0]
            .GetProperty("message")
            .GetProperty("content")
            .GetString();

        return content ?? "AI 未返回有效内容";
    }
}

/// <summary>AI 提供商配置</summary>
public class AiProvider
{
    public required string Name { get; init; }
    public required string BaseUrl { get; init; }
    public required string DefaultModel { get; init; }
    public required string DefaultApiKey { get; init; }
    public required string AuthHeaderName { get; init; }
    public required string AuthHeaderPrefix { get; init; }
    public Dictionary<string, object>? ExtraBodyFields { get; init; }
    public string Description { get; init; } = "";
}
