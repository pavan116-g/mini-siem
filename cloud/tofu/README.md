# cloud/tofu: AWS baseline for MiniSIEM (stage C1)

OpenTofu config for the AWS side of MiniSIEM. Everything here is free (IAM users
and keys cost nothing; the optional trail is off).

| File | What it does |
|---|---|
| `versions.tf` | Pins OpenTofu and the AWS provider; uses your `minisiem-admin` CLI profile |
| `variables.tf` | Region, profile, user names, `enable_trail` switch |
| `main.tf` | Collector user (only `cloudtrail:LookupEvents`), honeytoken user (no permissions), one access key each, optional trail + S3 bucket |
| `outputs.tf` | User names; key material marked `sensitive` so it is never printed |
| `.terraform.lock.hcl` | Exact provider build (committed) |

State (`terraform.tfstate`) is local and **gitignored**: it contains the key secrets.

```bash
aws login --profile minisiem-admin --region ap-southeast-2   # if the session expired
cd cloud/tofu
tofu init
tofu plan                     # shows what would change, changes nothing
tofu apply                    # creates the users + keys
cd ../.. && ./scripts/write-aws-env.sh   # keys -> .env, not shown
```

Tear down (stage C6): `tofu destroy` deletes the users and keys.

The honeytoken user is named like a real service account (`svc-backup-sync`)
because AWS error messages reveal the user name to whoever uses the key.
