using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Runtime.Versioning;

namespace WinSecAnalyzer.Services;

/// <summary>
/// 微步在线 ThreatBook API 服务 — IP 信誉查询
/// </summary>
[SupportedOSPlatform("windows")]
public class ThreatBookService
{
    // 微步 IP 信誉接口 (场景检测)
    private const string IpReputationUrl = "https://api.threatbook.cn/v3/scene/ip_reputation";
    private readonly HttpClient _http;

    public ThreatBookService()
    {
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
    }

    /// <summary>
    /// 查询 IP 信誉信息。返回解析后的结果。
    /// </summary>
    public async Task<ThreatBookResult> QueryIpAsync(string apiKey, string ip)
    {
        var parameters = new Dictionary<string, string>
        {
            ["apikey"] = apiKey,
            ["resource"] = ip,
            ["lang"] = "zh"
        };

        var content = new FormUrlEncodedContent(parameters);
        var response = await _http.PostAsync(IpReputationUrl, content);
        var json = await response.Content.ReadAsStringAsync();

        if (!response.IsSuccessStatusCode)
            throw new Exception($"微步 API HTTP 错误 ({(int)response.StatusCode}): {json}");

        return ParseResponse(json, ip);
    }

    private static ThreatBookResult ParseResponse(string json, string ip)
    {
        var result = new ThreatBookResult { Ip = ip };

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            result.ResponseCode = root.TryGetProperty("response_code", out var rc) ? rc.GetInt32() : -1;
            if (result.ResponseCode != 0)
            {
                result.VerboseMsg = root.TryGetProperty("verbose_msg", out var vm)
                    ? vm.GetString() ?? "未知错误" : "未知错误";
                return result;
            }

            result.VerboseMsg = "OK";

            if (!root.TryGetProperty("data", out var data) ||
                !data.TryGetProperty(ip, out var ipData))
                return result;

            // 威胁等级
            result.Severity = GetString(ipData, "severity");

            // 威胁判定
            if (ipData.TryGetProperty("judgments", out var judgments))
            {
                result.Judgments = judgments.EnumerateArray()
                    .Select(j => j.GetString() ?? "").Where(s => !string.IsNullOrEmpty(s)).ToList();
            }

            // 是否恶意
            result.IsMalicious = ipData.TryGetProperty("is_malicious", out var isMal) && isMal.GetBoolean();

            // 标签分类
            if (ipData.TryGetProperty("tags_classes", out var tagsClasses))
            {
                foreach (var tc in tagsClasses.EnumerateArray())
                {
                    if (tc.TryGetProperty("tags", out var tags))
                    {
                        foreach (var t in tags.EnumerateArray())
                        {
                            var tag = t.GetString();
                            if (!string.IsNullOrEmpty(tag)) result.Tags.Add(tag);
                        }
                    }
                }
            }

            // 基本信息
            if (ipData.TryGetProperty("basic", out var basic))
            {
                result.Carrier = GetString(basic, "carrier");
                if (basic.TryGetProperty("location", out var loc))
                {
                    var parts = new List<string>();
                    var c = GetString(loc, "country");
                    var p = GetString(loc, "province");
                    var ci = GetString(loc, "city");
                    if (!string.IsNullOrEmpty(c)) parts.Add(c);
                    if (!string.IsNullOrEmpty(p)) parts.Add(p);
                    if (!string.IsNullOrEmpty(ci)) parts.Add(ci);
                    result.Location = string.Join(" ", parts);
                }
            }

            // 应用场景
            result.Scene = GetString(ipData, "scene");

            // 置信度
            result.ConfidenceLevel = GetString(ipData, "confidence_level");

            // 更新时间
            result.UpdateTime = GetString(ipData, "update_time");

            // 永久链接
            result.Permalink = GetString(ipData, "permalink");
        }
        catch { }

        return result;
    }

    private static string GetString(JsonElement element, string property)
    {
        return element.TryGetProperty(property, out var val) ? val.GetString() ?? "" : "";
    }
}

/// <summary>微步 IP 信誉查询结果</summary>
public class ThreatBookResult
{
    public int ResponseCode { get; set; } = -1;
    public string VerboseMsg { get; set; } = "";
    public string Ip { get; set; } = "";

    // IP 基本信息
    public string Carrier { get; set; } = "";
    public string Location { get; set; } = "";

    // 威胁情报
    public string Severity { get; set; } = "";           // 无威胁 / 可疑 / 恶意
    public List<string> Judgments { get; set; } = new();  // 白名单 / CDN / 动态IP / 网关 等
    public List<string> Tags { get; set; } = new();       // 标签
    public bool IsMalicious { get; set; }

    // 场景与置信度
    public string Scene { get; set; } = "";              // 云厂商 / IDC / 动态代理
    public string ConfidenceLevel { get; set; } = "";    // 高 / 中 / 低

    // 其他
    public string UpdateTime { get; set; } = "";
    public string Permalink { get; set; } = "";

    /// <summary>生成可读的摘要字符串。</summary>
    public string ToSummary()
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrEmpty(Location))
            sb.AppendLine($"位置: {Location}");
        if (!string.IsNullOrEmpty(Carrier))
            sb.AppendLine($"运营商: {Carrier}");
        sb.AppendLine($"威胁等级: {Severity}");
        if (Judgments.Count > 0)
            sb.AppendLine($"判定: {string.Join(", ", Judgments)}");
        if (Tags.Count > 0)
            sb.AppendLine($"标签: {string.Join(", ", Tags)}");
        if (!string.IsNullOrEmpty(Scene))
            sb.AppendLine($"场景: {Scene}");
        sb.AppendLine($"置信度: {ConfidenceLevel}");
        sb.AppendLine($"恶意: {(IsMalicious ? "⚠ 是" : "否")}");
        if (!string.IsNullOrEmpty(Permalink))
            sb.AppendLine($"详情: {Permalink}");
        return sb.ToString().Trim();
    }
}
