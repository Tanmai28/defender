# Prompt: set up the website on Azure with the logs our SOC needs

Give the text below to whoever sets up the website on Azure, or paste it into the AI assistant they use. Fill in the parts in angle brackets.
Send nothing secret back by chat or email: no keys, passwords or connection strings. The SOC signs in with its own Azure account.

---

We are hosting the website `<name>` on Azure. Our security operations center (SOC) must read its logs, to detect and investigate attacks.
Please set up the hosting so that the following logs exist from the first day, and give the SOC read access to them.

**1. One Log Analytics workspace for the website**
- Create (or reuse) a Log Analytics workspace in the same region as the website, for example `law-<name>-security`.
- Keep the data for at least 30 days, and 90 days if the budget allows.

**2. Send the platform's logs there (Diagnostic settings on each resource, destination: the workspace above, "Resource specific" tables)**
- If it is an **App Service** (Web App): `AppServiceHTTPLogs` (every request: client IP, method, path, query, status, user agent, time taken),
  `AppServiceAppLogs`, `AppServiceConsoleLogs`, `AppServiceAuditLogs`, `AppServiceIPSecAuditLogs`, `AppServicePlatformLogs`.
- If it is behind **Azure Front Door** or an **Application Gateway**: its access log and its Web Application Firewall log
  (`FrontDoorAccessLog`, `FrontDoorWebApplicationFirewallLog`, or `ApplicationGatewayAccessLog`, `ApplicationGatewayFirewallLog`). Run the WAF in
  Detection mode at first, so it logs before it blocks.
- If it is a **Container App** or **AKS**: the console and system logs; the application must then write its own access log to standard output (see 3).
- If it is a **virtual machine**: the Azure Monitor Agent with a data collection rule that collects the web server's access log (IIS or nginx) and
  the Windows Security or Linux auth log.
- The subscription's **Activity log**, to the same workspace (who changed what in Azure).
- If people sign in with Microsoft Entra ID: the Entra **sign-in logs** and **audit logs**, to the same workspace.

**3. What the application itself should log (one JSON line per event, times in UTC)**
- Every request: time, client IP (the real one: from `X-Forwarded-For` when behind Front Door or a gateway), method, path, query, status, bytes,
  duration, user agent, and the signed-in user's name if there is one.
- Every sign-in, success or failure, with the user name and the client IP; password resets; account lockouts; changes of role or permission;
  file uploads (name, size, type); errors.
- Never log passwords, tokens, session cookies, API keys, card numbers or full personal data.

**4. Access for the SOC (read only)**
- Give the SOC's account `<SOC account e-mail, or the app registration's name>` these roles:
  `Log Analytics Reader` on the workspace, and `Reader` on the website's resource group.
- No role that can change anything. If an app registration is used instead of a person's account, its secret is handed over in person or through
  a secret store, never by chat or e-mail.

**5. Send back to the SOC team (none of this is secret)**
- Tenant (directory) id, subscription id, resource group, region.
- The workspace's name and its Workspace ID.
- The names and types of the website's resources (App Service, Front Door, Application Gateway, VM...).
- The website's public address, and whether it is behind Front Door or a gateway.
- Which of the logs above are switched on, and from what date.

**6. A check when it is done**
- In the workspace, under Logs, this query returns the last requests: `AppServiceHTTPLogs | take 10`
  (or `FrontDoorAccessLog | take 10`, `ApplicationGatewayAccessLog | take 10`, depending on the hosting).
