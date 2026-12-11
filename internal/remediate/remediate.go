// Package remediate maps rules to the place where a leaked credential can be
// revoked or rotated.
package remediate

import "strings"

// Info tells the user how to neutralise a leaked secret.
type Info struct {
	Provider string `json:"provider,omitempty"`
	URL      string `json:"url,omitempty"`
	Advice   string `json:"advice"`
}

type entry struct {
	prefix string
	info   Info
}

// Ordered: the first matching prefix wins.
var table = []entry{
	{"anthropic-oauth", Info{"Anthropic", "https://claude.ai/settings/account", "Log out of all sessions (Claude Code: /logout) to invalidate the token."}},
	{"anthropic", Info{"Anthropic", "https://console.anthropic.com/settings/keys", "Disable the key in the Anthropic Console and create a new one."}},
	{"openai", Info{"OpenAI", "https://platform.openai.com/api-keys", "Revoke the key and create a new one."}},
	{"openrouter", Info{"OpenRouter", "https://openrouter.ai/settings/keys", "Delete the key and create a new one."}},
	{"groq", Info{"Groq", "https://console.groq.com/keys", "Delete the key and create a new one."}},
	{"xai", Info{"xAI", "https://console.x.ai/", "Revoke the API key in the xAI console."}},
	{"perplexity", Info{"Perplexity", "https://www.perplexity.ai/settings/api", "Revoke the key and generate a new one."}},
	{"cohere", Info{"Cohere", "https://dashboard.cohere.com/api-keys", "Delete the key and create a new one."}},
	{"huggingface", Info{"Hugging Face", "https://huggingface.co/settings/tokens", "Invalidate the token and create a new one."}},
	{"replicate", Info{"Replicate", "https://replicate.com/account/api-tokens", "Delete the token and create a new one."}},
	{"langsmith", Info{"LangSmith", "https://smith.langchain.com/settings", "Delete the API key under Settings → API Keys."}},
	{"tavily", Info{"Tavily", "https://app.tavily.com/home", "Regenerate the API key."}},
	{"pinecone", Info{"Pinecone", "https://app.pinecone.io/", "Delete the key under API Keys and create a new one."}},
	{"supabase", Info{"Supabase", "https://supabase.com/dashboard/account/tokens", "Revoke the access token."}},
	{"aws-amazon-bedrock", Info{"AWS", "https://console.aws.amazon.com/bedrock/home#/api-keys", "Revoke the Bedrock API key."}},
	{"aws", Info{"AWS", "https://console.aws.amazon.com/iam/home#/security_credentials", "Deactivate and delete the access key in IAM, then review CloudTrail for use."}},
	{"gcp", Info{"Google Cloud", "https://console.cloud.google.com/apis/credentials", "Regenerate or delete the API key and add API/referrer restrictions."}},
	{"google-oauth-client-secret", Info{"Google Cloud", "https://console.cloud.google.com/apis/credentials", "Reset the OAuth client secret."}},
	{"google-oauth-refresh-token", Info{"Google", "https://myaccount.google.com/permissions", "Remove the app's access under Third-party connections; this invalidates the refresh token."}},
	{"google-oauth-access-token", Info{"Google", "https://myaccount.google.com/permissions", "Access tokens expire in ~1h; revoke the app grant if a refresh token also leaked."}},
	{"azure", Info{"Microsoft Entra ID", "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade", "Delete the client secret under Certificates & secrets and create a new one."}},
	{"github", Info{"GitHub", "https://github.com/settings/tokens", "Delete the token (or regenerate it) and review the security log."}},
	{"gitlab", Info{"GitLab", "https://gitlab.com/-/user_settings/personal_access_tokens", "Revoke the token."}},
	{"bitbucket", Info{"Bitbucket", "https://bitbucket.org/account/settings/app-passwords/", "Revoke the credential."}},
	{"npm", Info{"npm", "https://www.npmjs.com/settings/~/tokens", "Delete the token."}},
	{"pypi", Info{"PyPI", "https://pypi.org/manage/account/token/", "Remove the API token."}},
	{"stripe", Info{"Stripe", "https://dashboard.stripe.com/apikeys", "Roll the key (Developers → API keys → Roll key)."}},
	{"slack-webhook", Info{"Slack", "https://api.slack.com/apps", "Regenerate the incoming webhook URL."}},
	{"slack", Info{"Slack", "https://api.slack.com/apps", "Rotate or revoke the token in the app's OAuth & Permissions page."}},
	{"discord", Info{"Discord", "https://discord.com/developers/applications", "Reset the bot token / client secret."}},
	{"telegram", Info{"Telegram", "https://t.me/BotFather", "Send /revoke to @BotFather to issue a new bot token."}},
	{"twilio", Info{"Twilio", "https://console.twilio.com/us1/account/keys-credentials/api-keys", "Delete the API key."}},
	{"sendgrid", Info{"SendGrid", "https://app.sendgrid.com/settings/api_keys", "Delete the API key."}},
	{"mailgun", Info{"Mailgun", "https://app.mailgun.com/settings/api_security", "Rotate the API key."}},
	{"digitalocean", Info{"DigitalOcean", "https://cloud.digitalocean.com/account/api/tokens", "Delete the token."}},
	{"heroku", Info{"Heroku", "https://dashboard.heroku.com/account/applications", "Revoke the authorization / regenerate the API key."}},
	{"cloudflare", Info{"Cloudflare", "https://dash.cloudflare.com/profile/api-tokens", "Roll or delete the token."}},
	{"vault", Info{"HashiCorp Vault", "", "Revoke the token with `vault token revoke`."}},
	{"hashicorp-tf", Info{"HCP Terraform", "https://app.terraform.io/app/settings/tokens", "Delete the token."}},
	{"datadog", Info{"Datadog", "https://app.datadoghq.com/organization-settings/api-keys", "Revoke the key."}},
	{"sentry", Info{"Sentry", "https://sentry.io/settings/account/api/auth-tokens/", "Revoke the token."}},
	{"shopify", Info{"Shopify", "https://admin.shopify.com/settings/apps/development", "Rotate the app credentials."}},
	{"linear", Info{"Linear", "https://linear.app/settings/account/security", "Revoke the API key."}},
	{"notion", Info{"Notion", "https://www.notion.so/my-integrations", "Refresh the integration secret."}},
	{"atlassian", Info{"Atlassian", "https://id.atlassian.com/manage-profile/security/api-tokens", "Revoke the API token."}},
	{"doppler", Info{"Doppler", "https://dashboard.doppler.com/workplace/tokens", "Revoke the token."}},
	{"1password", Info{"1Password", "https://my.1password.com/", "Rotate the service account token / secret key."}},
	{"private-key", Info{"", "", "Generate a new key pair, deploy it, and remove the old public key everywhere it is trusted."}},
	{"jwt", Info{"", "", "Revoke the session/refresh token if possible; if the token never expires, rotate the signing key."}},
	{"url-credentials", Info{"", "", "Change the database/service password and update the connection string from a secret store."}},
	{"authorization-bearer", Info{"", "", "Revoke the bearer token with the issuing service."}},
	{"curl-auth", Info{"", "", "Revoke the credential used in the curl command."}},
	{"pii-credit-card", Info{"", "", "Personal data, not a credential: delete the transcript or redact it with `secretrail redact`."}},
	{"pii-", Info{"", "", "Personal data, not a credential: delete the transcript or redact it with `secretrail redact`."}},
	{"generic", Info{"", "", "Verify whether this is a real credential; if so, rotate it with its issuer."}},
}

// For returns remediation guidance for a rule id.
func For(ruleID string) Info {
	for _, e := range table {
		if strings.HasPrefix(ruleID, e.prefix) {
			return e.info
		}
	}
	return Info{Advice: "Rotate the credential with its issuer, then redact the transcript."}
}
