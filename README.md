# Phishing Email Detector - LangGraph Parallel Workflow

A beginner-friendly LangGraph project that reviews a pasted email for common
phishing indicators and suggests what to do next.

## What the Graph Does

The graph summarizes the email, then runs three specialist analyses in
parallel:

1. **Sender details** - checks the display name, sender address, and claimed
   organization or domain for mismatches.
2. **Links and attachments** - looks for visible URL/domain mismatches,
   shortened or suspicious links, and potentially risky attachment names or
   types.
3. **Pressure tactics** - identifies urgency, threats, rewards, and unusual
   requests for money, credentials, or other sensitive information.

A decision node combines all three analyses and routes to one of two final
outputs:

- `safe_email_note` - explains that no strong warning signs were found in the
  supplied text, while reminding the user that this is not a safety guarantee.
- `phishing_warning_report` - summarizes the findings and provides
  risk-reduction steps.

```text
[Email text]
     |
understand_email
     |
     +--> analyze_sender_details --------+
     +--> analyze_links_and_attachments -+--> decide_email_risk
     +--> analyze_pressure_tactics ------+         |
                                          conditional
                                       /              \
                              safe_email_note   phishing_warning_report
                                      |                  |
                                     END                END
```

## Project Files

```text
phishing_email_graph.py   Phishing email LangGraph workflow
requirements.txt          Python dependencies
.env.example              Example environment configuration
.gitignore                Files excluded from version control
```

## Setup

### 1. Create and activate a virtual environment

```powershell
python -m venv venv
venv\Scripts\activate
```

On macOS/Linux:

```bash
python -m venv venv
source venv/bin/activate
```

### 2. Install dependencies

```powershell
pip install -r requirements.txt
```

### 3. Configure your OpenAI API key

Copy the example environment file:

```powershell
copy .env.example .env
```

Set your key in `.env`:

```text
OPENAI_API_KEY=your-openai-api-key
```

Never commit your real `.env` file.

### 4. Run phishing_email_graph.py 

```powershell
# Phishing email detector
python phishing_email_graph.py
```

Paste the email at the prompt. The command-line prompt accepts one line. For
multiline input, call the Python function described below.

## Use as a Python Function

The graph exposes `run_phishing_email_check(email_text)`. It validates that the
input is not empty, runs the graph, prints the final report and node message
log, and returns the final state.

```python
from phishing_email_graph import run_phishing_email_check

email = """From: Support <help@example.invalid>
Subject: Verify your account

Please verify your account immediately using the link in this message.
"""

result = run_phishing_email_check(email)
print(result["is_suspicious"])
print(result["final_report"])
```

The first execution requires a configured OpenAI API key and makes model
requests for the email summary, each specialist analysis, and the final risk
decision.

## LangGraph Concepts

| Concept | Where It Appears |
|---|---|
| Pydantic state | `PhishingEmailState` |
| Input/context node | `understand_email` |
| Parallel specialists | `analyze_sender_details`, `analyze_links_and_attachments`, `analyze_pressure_tactics` |
| Fan-in and decision | `decide_email_risk` receives all three specialist outputs |
| Conditional routing | `route_after_decision` chooses a final output |
| Final outputs | `safe_email_note` or `phishing_warning_report` |
| Message accumulation | `messages: Annotated[list[str], operator.add]` |
| Main entry point | `run_phishing_email_check(email_text)` |

## Safety and Limitations

This tool only reviews the email text provided to it. It does not verify the
sender, resolve or visit links, or scan attachments. A message classified as
having no strong warning signs is **not guaranteed safe**. Verify unexpected
requests using a website or contact method you already know is official. Do not
click suspicious links, open unexpected attachments, or share sensitive
information based only on this analysis.
