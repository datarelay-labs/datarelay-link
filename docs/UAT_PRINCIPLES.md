# Data Relay Link — User acceptance test (UAT) principles

**Owner decision, 2027-01-02.** UAT shows whether an ordinary customer can install and use the product in a real environment. Passing automated tests is not its purpose. These principles govern every UAT the owner or a partner is asked to run, and the rehearsal before it. They add to the [Full User E2E contract](FULL_USER_E2E_SCENARIOS.md) and the [test method policy](E2E_TEST_METHOD_POLICY.md); they replace neither.

## 1. The environment is the customer's, not the developer's

- Test hosts follow the way customers run their hosts. The reference is the production environment the owner names. SSH accepts a password and a public key where the reference does.
- A cloud image or a test seed that differs from the reference (for example a locked password or `ssh_pwauth: false`) is an environment defect. It is corrected before the owner is asked to start.
- Production is a reference to compare with. It is never changed for a UAT.
- Access stays limited to the source addresses the test needs. Opening a published port to every address is not a way to make a test pass.

## 2. The client is an ordinary computer

- The tester starts from a clean, ordinary computer with the commands a customer types, for example `ssh -p 6000 user@host`.
- No step depends on a test key, an SSH config file, an alias, a special option, a helper script, an entry in a hosts file, a private CA in the trust store, a preset proxy or a file placed in advance. What a customer also has to prepare (DNS records, firewall ports, a provider token) is listed as a prerequisite with the way to do it.
- The first connection shows the host key question, and the tester can compare the fingerprint with the one on the target.

## 3. The rehearsal is what the tester will do

- Before the owner is asked to start, the same commands and screens are run from a client that meets section 2, in the order of the guide, on the state the tester will have.
- A script may collect evidence. It may not stand in for the product's own behavior, and its PASS is not a UAT result.
- A step that could not be rehearsed (a password, a login, an approval by the owner) is marked so in the guide. It is NOT_RUN until the owner reports it.
- The rule in `AGENTS.md` that E2E uses the configured SSH settings without a host key check is for automated E2E only. It does not apply to UAT or its rehearsal.

## 4. SSH is verified to the login

- Password and public key are tested apart from each other, from the host key question to the shell of the target.
- The target's authentication policy, accounts, `authorized_keys` and host keys are the same before and after the product is installed, changed and removed.
- A direct connection and one through Link give the same host key, offer the same methods and end the same way.
- A refusal by an access rule and a refusal of the login by the target are reported as different results.

## 5. The guide

- It names the place of each step by the hostname seen after login. An SSH alias appears only in the command that first opens a window.
- Every menu, answer, command and expected result can be copied. Menu items are chosen by name; a number is given only for the state the guide describes, because numbers move when objects are added.
- If the tester's state differs from the guide, the guide is corrected for that state. The tester is not asked to start again.

## 6. Results

- Each finding is one of: product defect, environment defect, guide defect, test defect. The evidence is recorded with it. Only product defects change the product.
- Data and settings made during a UAT are kept. A reset or reinstallation during a running UAT needs the owner's agreement.
- Passwords, tokens and keys are typed by the owner at a hidden prompt. They are never asked for in a chat or written to a log or a document.
