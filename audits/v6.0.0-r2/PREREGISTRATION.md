# Announcement of the second audit of version 6

After the [first audit of version 6](../v6.0.0/PREREGISTRATION.md), we wrote most of the program anew. So we ask again, about the new code. This page was published before the first model was asked.

**The new code is not public yet.** We publish it with the release, together with all prompts, all answers as we received them, and a report on what became of each finding. Until then, this page has the hashes of the prompts. Each prompt contains the complete text of the files that it is about. So nobody can change the code or a question later without a hash that no longer fits.

## Who is asked

| Model | Longest answer, in tokens | Reasoning | Temperature |
| --- | --- | --- | --- |
| `anthropic/claude-fable-5.2` | 128,000 | `reasoning.max_tokens` 64,000 | 0.2 |
| `anthropic/claude-opus-5.6` | 128,000 | `reasoning.max_tokens` 64,000 | 0.2 |
| `google/gemini-4-neon` | 256,000 | `reasoning.effort` high | 0.2 |
| `openai/gpt-6.3-astra` | 128,000 | `reasoning.effort` high | 0.2 |

Each of them gets each prompt once, by itself, through [OpenRouter](https://openrouter.ai). If an answer is empty or was cut off because it became too long, the same question is asked again with less reasoning, at most twice. That is what [`audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py) does by itself. We publish failed attempts too.

## What is asked

| Prompt | What is in it | Bytes | SHA-256 |
| --- | --- | --- | --- |
| `p01-format` | the specification, the formats of older versions, and the code that computes digests | 115,436 | `e877afbfa058cd105825c3b7bc2f2f010b2027baeee02158d00f5dfdda4594b9` |
| `p02-verify` | the code that verifies commits, branches and tags | 89,709 | `0f765a63800f7806d1da171f6a28d66963081acd4def5b0caa991aef7d9e3ca2` |
| `p03-tags-and-evidence` | tags, and what is kept after an alarm | 105,928 | `e4666d378752256083139ae83067a2cad5a1cc6dd85016c4501cfe6ec3f65f0d` |
| `p04-git-and-hooks` | running Git, files, and the hooks | 114,430 | `4dad63cae74efc5456b9af60717c689e3161446b53d498464844a5d84ed9a8c2` |
| `p05-notebook-and-signing` | the Notebook, and signing stamped commits again | 96,547 | `4f12ff67f3c2e566e99bbc5d0730b16f86ecad3b8def2330985f6c83851a2849` |
| `p06-what-hooks-remember` | what a hook takes over from an earlier one | 102,363 | `3acc3f387136de3d67a49724256eb0b1db2c425786d818c74a56f1b2191e1b62` |
| `p07-actions-and-index` | reading workflows, the lockfile and the policy, and the index | 112,149 | `2297d2f102b00d2f00da806b3003173e2cb58e9a16eb0cb19089126a8dbc13b0` |
| `p08-commands` | the commands, their help, and `git bolt doctor` | 99,654 | `8f1180d6f6832da9c5bdc46c91016255cc4400f9f923537f579e13f064d7e18f` |
| `p09-releases` | the installer, the workflows, and the scripts for releases | 85,448 | `deadddd44c1f53bb0e24921c87d1686aab8486331cee6bec7bbe2c7a52c6974d` |
| `p10-specification-and-proofs` | the specification, the proofs in Lean, and the second implementation | 117,416 | `dcb0ead5346b33d2683cbe63ca9db6e674e9f2d1dc3c9e32b04aea314afa65c1` |
| `p11-everything` | all documents and the whole source code | 652,550 | `403888429b6c0818a2dc514eeac93e7e3e0b3261e5fd2cd5cef4aa203153aea5` |

The source code comes from the commit with the Git ID `5fc48527411f6cb953272f8b8a20103d1b4ac95a` and the digest `b3:cq4sxazwqaww1nq66awr41memtj7yq4agkvek9dekdnvfpr9pgv1` (by the rules of version 6).

## What happens then

We check each finding in the code. What Git or GitHub does is tried out. Each finding gets one of these outcomes: fixed, no mistake, or accepted as a limit that the documents name. The [manual](https://github.com/servil-software-factory/.github/blob/main/manual/05-preregistered-audits.md) describes the whole procedure.
