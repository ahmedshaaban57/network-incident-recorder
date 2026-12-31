# 8. Everything we did on GitHub, step by step

This page assumes you have never used GitHub. Each step says **what we did, how, and why**. The facts come from the repository itself, last checked on 24 December 2026; dates are UTC.

## First: Git and GitHub are not the same thing

- **Git** is a program on your computer that keeps versions of your project over time. It is like a Save button that remembers every earlier save.
- **GitHub** is a website that holds the project, so that it is safe outside your computer and others can see it or work on it.

## Words you will meet

| Word | Simple meaning |
|---|---|
| **Repository (repo)** | The project folder with its whole history |
| **Commit** | One save, with a message saying what changed |
| **Push** | Send saves from your computer to GitHub |
| **Pull / Fetch** | Bring what is new from GitHub to your computer |
| **Clone** | Download the whole repository for the first time |
| **Branch** | A side copy of the work, to try things without breaking the original |
| **master** | The main branch, holding the accepted version |
| **Pull request (PR)** | A request: "take this branch's work into the main one". It shows the difference before you agree |
| **Merge** | The acceptance: the work goes into the main branch |
| **Conflict** | Two people changed the same lines, so someone must choose |
| **Tag** | A fixed name on one commit, such as `v1.0` |
| **Release** | A page for users built on a tag: "this is the version to download" |
| **Actions** | GitHub's computers that run commands for you, such as tests |

> Inside the program itself, **branch** means something else entirely: a company site, such as the Cairo office.

## The steps, in order

### Step 1: we created the repository (13 December)

- **What:** a repository named `network-incident-recorder`, set to **private**.
- **How:** on Ahmed's GitHub account.
- **Why private:** only Ahmed, and people he allows, can see it until it is ready.

Before that, on 12 December, the code was kept with Git in the cloud only.

### Step 2: we uploaded the code (13 December)

- **What:** two branches, `master` and `cloud-dev`.
- **How:** from the laptop with `git push`. A fresh copy was then downloaded and compared, and it matched.
- **Why two:** `master` is the accepted version. `cloud-dev` is the one the laptop follows.

### Step 3: we told Git what to leave alone

- **`.gitignore`** lists things that are never uploaded, such as your database, your captures and keys. **Why?** A network recording can contain private data.
- **`.gitattributes`** says not to change line endings in evidence files. **Why?** Windows and Linux end lines differently. If Git changed them, the file's fingerprint (SHA-256) would change, as if someone had tampered with it.

### Step 4: we connected the laptop (13 December)

- **What:** `SYNC_NOW.bat` brings the latest `cloud-dev`.
- **How:** it runs `fetch` (look for news) and then a **fast-forward**, which only moves ahead. If you changed something locally, it stops and tells you; it never erases your work.
- **Why:** so that nobody has to type Git commands.

**A problem on 21 December:** it said "Another sync is running". The script uses a lock file so that it cannot run twice at once, and most likely a sync was closed halfway and left its lock behind. It used to wait 30 minutes. Now it checks whether the earlier sync is really alive, and if not it removes the lock and continues.

### Step 5: each job in its own branch (from 14 December)

- **What:** Claude does not write straight to `master`. It makes a branch with a name like `claude/project-thread-...`.
- **Why:** if the work is wrong, the main version is unharmed.
- **Now:** there are 24 of these, plus `master` and `cloud-dev`. The old ones are finished and do no harm.

### Step 6: we turned on GitHub Actions (14 December)

- **What:** a file, `.github/workflows/tests.yml`. On every upload GitHub ran the tests on Linux and Windows. This is called **CI**.
- **Why:** our cloud machine is Linux only, and we needed to check Windows.
- **The first two runs failed, which was useful.** They showed that old PowerShell drops quotation marks and that Git was changing line endings. Both were fixed and the third run passed.

### Step 7: the first pull request (14 and 15 December)

- **What:** [PR 1](https://github.com/ahmedshaaban57/network-incident-recorder/pull/1), with TLS, OpenTelemetry, file upload and the installer.
- **How:** opened from the branch towards `master`, tests passed, Ahmed agreed, and it was merged.
- **Why a PR and not a direct upload:** all the changes are on one page, with a record of when and why they went in.

PR 2, which fixed the port 8765 problem, also went in on the 15th.

### Step 8: two pull requests open together (16 December)

PR 3 (Sysmon) and PR 4 (QUIC) both changed `README.md` and `MORNING_REPORT.md`. That is a **conflict**. The solution was to keep both texts.

### Step 9: pull requests on top of each other (20 and 21 December)

- **What:** 17 pull requests, 5 to 21, each built on the one before. These are called **stacked PRs**.
- **Picture it:** floors of a building. The third floor needs the second to be there.
- **Why:** the work went on overnight with nobody merging, and each part needed the one before. Splitting it kept each PR about one thing.
- **The downside:** they must go in order, and a fix on a lower floor has to be carried up.

CI helped here too: it found a difference in a newer TShark and a time-reading problem on Python 3.10.

### Step 10: the GitHub tests stopped (21 December)

- **What happened:** GitHub began showing red marks without running a single test. Its message spoke of an account payment problem or a spending limit that needed raising.
- **Why:** in a private repository, Actions use up a free monthly allowance. It had most likely run out, but we did not confirm that. In a public repository the standard machines are free.
- **So the red mark did not mean the code was wrong.** The same tests passed on our side.

**All the numbers:** 129 runs: 43 passed, 85 failed, 1 was cancelled. The failures are of two kinds: real problems that were fixed, and runs that never started.

### Step 11: we merged everything (21 December)

- **What:** PRs 3 to 21 went into `master` in about 5 minutes, after Ahmed agreed.
- **How:** for each one, point it at `master`, then merge, in order. We used a **merge commit**, which keeps all the earlier saves as they were.
- **Then:** `cloud-dev` was moved forward to the same place, so the laptop could get it.

### Step 12: we stopped the automatic tests (21 December)

- **What:** both workflow files now use `workflow_dispatch`, meaning "run only when someone presses Run workflow".
- **Why:** Ahmed asked for it. Claude runs the tests before each PR.
- The second file, `hard-tests.yml`, was set to run weekly and never ran on GitHub. The hard tests ran in the cloud machine.

### Step 13: Stallmark and the licence (21 December)

- **PR 22:** the viewer, the name and the guides.
- **PR 23:** the `LICENSE` file. GitHub reads it and shows **MIT** on the repository page. [Why MIT?](07-license.en.md)

## Releases: the confusing part

### What is a release?

The code in `master` changes all the time. People need a fixed version with a number. A **release** is that page: a number, notes on what is new and a download link. GitHub adds a zip of the code by itself.

**Picture it:** `master` is the kitchen. A release is the plate that goes to the customer.

### What are Draft, Pre-release and Latest?

| Kind | Meaning | Who sees it |
|---|---|---|
| **Draft** | Still being written, saved for you | Only people who can edit the repository |
| **Pre-release** | Published, but marked as a test version | Everyone who can see the repository |
| **Normal release** | Published and ready. The newest is marked **Latest** | Everyone who can see the repository |

The button **Draft a new release** has a confusing name: it only opens the writing page. Nothing is published until you press **Publish release**.

### What does `v0.4.0-rc1` mean?

- `v` is for version.
- `0` is the big version. Zero means early days.
- `4` is the batch of features.
- `0` is for fixes.
- `rc1` is **release candidate** number 1: "we think it is ready; try it before we call it final".

### What did we do about it?

**Done:** the number `0.4.0rc1` was written in the code and the README was prepared.

**What Claude could not do:** the release itself. The cloud machine tried to upload the tag and GitHub refused with a 403, meaning "you are not allowed". So it was left as a step for Ahmed.

**What Ahmed did on 24 December, in this order:**

1. **Repeated the real test on the laptop first.** It showed the server's time, so nothing known was broken.
2. **Made the repository public,** so that people can see and download it.
3. **Published the pre-release** `v0.4.0-rc1` from `master`, at commit `9efc4e8`. The **tag** fixes that number to that commit for good: `master` can keep changing, and the tag still gives the same files.

**What we checked after that:** Claude opened the page without signing in, saw the **Pre-release** label, downloaded the zip and ran all 321 tests from it on Linux. A first start from the zip on a clean Windows came later, on 30 December ([stage 16](04-story.en.md)).

**Why a pre-release and not a normal one?** At that time it had been tried on one Windows laptop only, and the first real recording there still found a bug. It would be wrong to call it final so early.

## How to make a release yourself

These are the steps Ahmed followed. For the next version, change the number.

1. Open the repository page. On the right, click **Releases**.
2. Click **Draft a new release**.
3. Click **Choose a tag** (or **Select tag**), type `v0.4.0-rc1`, then choose **Create new tag**.
4. Under **Target** choose `master`. This says: make the version from this code.
5. In **Release title** type `Stallmark v0.4.0-rc1`.
6. Describe what is new. You can copy this:

```text
First public test version of Stallmark.
Drop a packet capture, HAR, or other supported file, and it tells you
which step of a slow request took the time.

Start on Windows
1. Install Python 3.10 or newer from python.org.
   For network captures, install Wireshark too.
2. Under Assets, download "Source code (zip)". Right-click it and
   choose Extract All.
3. In the extracted folder, double-click START_NIR.bat.
```

7. Tick the box that mentions **pre-release**.
8. To finish later, press **Save draft**. When ready, press **Publish release**.

**You should see:** a page with the title, a **Pre-release** label and, below it, **Assets** with two Source code files.

**If you make a mistake:** you can edit or delete it on the same page. Anyone who already downloaded the file keeps their copy.

**The versions after it:** `v0.4.0-rc2` was published on 29 December, because a lot was added after `rc1` (PRs 32 to 37). `v0.4.0` is the final one, after the test on a clean Windows. `v0.4.1` followed it: faster and smaller, with the same results. For a final release, change the number in the code first (`pyproject.toml` and `nir/__init__.py`), follow the same steps with the new number, and leave the pre-release box empty.

## How to make the whole repository public yourself

This is **different** from a release:

| | Release | Public |
|---|---|---|
| What it does | Puts out a numbered version | Opens the whole repository to everyone |
| If the repository is private | Only people with access see the release | |
| Do you need both? | No | No, but the sensible order is public, then release |

1. Open the repository and click **Settings** at the top.
2. Scroll to the bottom, to **Danger Zone**.
3. Beside **Change repository visibility** click **Change visibility** and choose public.
4. Confirm that it is the right repository.
5. Click **I have read and understand these effects**.
6. Click **Make this repository public**.

**You should see:** the word **Public** beside the repository's name.

**What becomes visible?** The code, the whole history from the first commit, the PRs and their text, and old Actions results. Anyone can **fork** it, which means make their own copy.

**Can you go back to private?** Yes, in the same place. But anyone who took a copy keeps it.

## All the pull requests

| No. | About | Merged (December) |
|---|---|---|
| 1 | TLS, OpenTelemetry, file upload, installer, CI | 15 |
| 2 | Works even when port 8765 is busy | 15 |
| 3 | Reading Sysmon files | 21 |
| 4 | Timing QUIC / HTTP3 | 21 |
| 5 | Tidying folders and checking licences | 21 |
| 6 | Study of 10 similar tools | 21 |
| 7 | Reading a cut-off capture | 21 |
| 8 | Noting packets that were sent again | 21 |
| 9 | Missing packets become `ambiguous` | 21 |
| 10 | A failed DNS lookup is shown as failed | 21 |
| 11 | Advice for every missing number | 21 |
| 12 | The hard tests and their report | 21 |
| 13 | Clear error messages | 21 |
| 14 | Advice for combined steps | 21 |
| 15 | Packets out of order | 21 |
| 16 | Large files: faster, with less memory | 21 |
| 17 | Resent packets inside TLS and after the response | 21 |
| 18 | Joining DNS to the right request | 21 |
| 19 | The simple viewer | 21 |
| 20 | `START_NIR.bat` | 21 |
| 21 | README and version number | 21 |
| 22 | Stallmark: the viewer and guides | 21 |
| 23 | The MIT licence | 21 |
| 24 | This page, and the sync fix | 22 |
| 25 | The Arabic page, comparing days, less memory for big files | 22 |
| 26 | Inside HTTP/2 and HTTP/3, Firefox, the internet check, the new logo, bigger captures | 22 |
| 27 | The desktop icon, one version in both places, connections that never opened | 23 |
| 28 | The final logo: an S made of network nodes | 23 |
| 29 | Reading connections whose packets were captured out of order | 24 |
| 30 | A clear message for spare browser connections | 24 |
| 31 | This page after going public and the first pre-release | 24 |
| 32 | Repeated connection failures as one line | 24 |
| 33 | Which program made each request | 24 |
| 34 | Network travel or server work | 24 |
| 35 | An unused connection is no longer named as the cause | 28 |
| 36 | Finishing the project: requests that failed, saved data, ready examples, less memory, the study book | 29 |
| 37 | Every test runs on Windows; a damaged database is closed | 29 |
| 38 | Version 0.4.0, after a first start on a clean Windows | 30 |
| 39 | Version 0.4.1: faster and smaller, and "build it from zero" | 30 |

## Questions you may get

**Why does it say you opened the PRs?**
Claude worked through your connected account. A PR shows the account's name, but most commits name Claude as their author.

**Merge or release: what is the difference?**
A merge brings work into the main version. A release tells people "take this version".

**Tag or branch?**
A branch moves with every new commit. A tag stays where it is.

**Are there any issues?**
No. An **issue** is a note describing a problem or request. Once the repository is public, people may write to you there.

Sources: GitHub's own pages on [releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository), [visibility](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility) and [Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions).

---

[Previous](07-license.en.md) · [Index](README.md) · [العربي](08-github.ar.md)
