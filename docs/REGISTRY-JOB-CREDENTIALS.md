# Registry references in Agent jobs

The Server and builder jobs accept an endpoint plus `credential_ref: press-default`. The job wrapper rejects inline credentials before SQLite or RQ is touched, and image-builder instances hold only the reference. The worker resolves the configured endpoint at execution time. A registry job without its local credential fails closed.

Before deployment, have the credential operator provision `registry-credentials.json` in the Agent working directory as an Agent-user-owned regular file at mode `0600`. Keep it outside Git, Agent job payloads, backup logs and command arguments. Use the protected configuration channel and atomically replace the file at rotation. The file is separate from `config.json` because the ordinary Agent configuration may be returned by other API operations. Its shape is:

```json
{
  "press-default": {
    "urls": ["registry.example.invalid"],
    "username": "fixture-user",
    "password": "fixture-value"
  }
}
```

The URL must exactly match an approved endpoint as sent by Press, including any scheme or port already configured. A push's target must also match the authorized registry. Provision every worker host that receives registry jobs, including the bounded runner.

Close dispatch, retries and consumers for registry work. Settle legacy queued and running jobs before placing the new credential. Deploy all receiving Agents and the matching controller, then Press's reference-producing change, while held. Old Agents cannot consume new references, and new Agents reject inline credentials. Keep the gate closed if rolling back either side. Exercise pending and running status, a success, an auth failure, pull and push with a dummy credential before rotation.
