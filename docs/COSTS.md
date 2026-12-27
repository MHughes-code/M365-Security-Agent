# Operating costs

| Cost driver | How to measure and control it |
|---|---|
| Azure OpenAI | Find `Agent run finished` in Application Insights. Sum input, cached input and output across related runs including approvals or continuations, without adding cached tokens to the input total or reasoning tokens to the output total a second time. Apply the model deployment's pricing to those categories. Measure representative questions, vary conversation memory and supported reasoning effort, and narrow hunting output to reduce input. Check trace sampling before extrapolating from totals. [Azure OpenAI pricing](https://azure.microsoft.com/en-us/pricing/details/azure-openai/) |
| Linux Flex Consumption | Measure executions, active memory and duration, and any always-ready baseline. Review billed usage by resource. The repository configures a five-minute function timeout. [Functions pricing](https://azure.microsoft.com/en-us/pricing/details/functions/) |
| Azure Storage | Measure capacity and read, write, list and delete operations for host data, deployment packages, blob state and tables. Scope the state lifecycle rule and review retention. [Blob pricing](https://azure.microsoft.com/en-us/pricing/details/storage/blobs/), [Table pricing](https://azure.microsoft.com/en-us/pricing/details/storage/tables/) |
| Application Insights | Measure ingestion and retained data in the associated workspace. The host enables sampling and excludes Requests from sampling. Review diagnostic log levels and sampling before changing either. [Azure Monitor pricing](https://azure.microsoft.com/en-us/pricing/details/monitor/) |
| Optional Log Analytics search | Measure ingestion, retention and billed scans in Azure Monitor. The approval card estimate uses recent Usage records and can be unknown. Unknown estimates have a 31-day window cap. Some schema lookups also scan data. Narrow the window and allowlist to control usage. [Long-term log search](LONG-TERM-LOGS.md), [Azure Monitor pricing](https://azure.microsoft.com/en-us/pricing/details/monitor/) |
| Graph and Defender | The Graph endpoints and Advanced Hunting calls used here have no separate per-call charge under the documented models. Licences, service quotas and throttling still apply. [Graph metered APIs](https://learn.microsoft.com/en-us/graph/metered-api-list), [Advanced Hunting quotas](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview#quotas-and-usage-parameters) |

In Azure **Cost Management → Cost analysis**, filter to the resource group and
group by resource or service. Compare actual usage with a representative
test period. See [Configuration](CONFIGURATION.md) for limits and
[Troubleshooting](TROUBLESHOOTING.md) for Application Insights queries.
