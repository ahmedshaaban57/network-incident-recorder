# 7. Why do we use the MIT licence?

**Short answer:** once the code is public, people need to know what they may do with it. MIT says: "use it freely, keep my name on it, and I am not responsible if something goes wrong."

## What is a licence?

Code is like a book: as soon as you write it, the rights belong to its author automatically. You do not need to register it.

A **licence** is where the author says what others may do, and on what conditions.

## What if we publish on GitHub without one?

Many people think "public" means "take it". It does not.

Without a licence, people can look at the code and fork it inside GitHub, but they have **no clear permission** to use, change or publish it. Companies and careful programmers will stay away.

## What does MIT say?

It is named after the American university MIT. The text is very short; read it in [LICENSE](../LICENSE).

| | |
|---|---|
| ✅ Allowed | Use, copy, change, publish and even sell the code |
| 📌 Condition | Keep the line `Copyright (c) 2026 Ahmed Shaaban` and the licence text with every copy |
| 🛡️ Your protection | The code comes "as is", with no warranty. The licence says the author is not liable for problems |

**Example:** a company puts Stallmark inside a product it sells. That is allowed. It does not have to pay you or publish its own code, but it must keep the copyright line and licence text.

## Why MIT and not another licence?

| Licence | The idea | When to choose it |
|---|---|---|
| **MIT** | Do what you want, keep my name | You want as many people as possible to use it easily |
| **Apache-2.0** | Like MIT, plus a clear patent permission and a few more conditions | A large project involving companies |
| **GPL** | Anyone who distributes a changed version must publish its code under the same licence | You want the code and its changed versions to stay open |

A **patent** is a legal right over an idea or method, not over the code itself.

We chose MIT because:
1. The project is meant for anyone to try and learn from.
2. It is short, and easy to understand and explain.
3. It is very well known, so people recognise it without asking a lawyer.
4. It fits: no external library inside the program forces a particular licence on us.

**The downside:** someone can take the code, improve it and keep the result closed. If that bothers you, GPL fits better.

## TShark is GPL. Doesn't that force GPL on us?

Our understanding is no. TShark is a separate program that users install themselves; we start it and read its output. We copied no code from it and do not ship it. Copying its code into ours would be a different matter.

## Is everything in the repository MIT?

No. Some things belong to others and keep their own licence:
- The Sysmon sample files from Splunk: **Apache-2.0**, with [the text beside them](../fixtures/sysmon/attack_data/LICENSE).
- The REA tool lists in the evidence: **MIT** under their author's name, [text here](../docs/evidence/REA-LICENSE.txt).

The full list is in [THIRD_PARTY.md](../docs/THIRD_PARTY.md).

## Can we change it later?

Yes, for new versions. Anyone who took an MIT copy keeps that permission for that copy. If other people have contributed code, you need their agreement to change the licence of their part.

## If someone asks "why MIT?"

> "Without a licence nobody has clear permission to use the code. I chose MIT because it is simple and well known, and lets anyone use it if they keep my name, with no warranty from me. If I wanted to force people to open their changes, I would have chosen GPL."

This page is a simple explanation, not legal advice.

---

[Previous](06-questions.en.md) · [Index](README.md) · [Next](08-github.en.md) · [العربي](07-license.ar.md)
