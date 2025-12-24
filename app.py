# app.py
print("APP STARTED")

from rules import scan_prompt, sanitize_prompt

def fake_model_response(user_prompt: str) -> str:
    return f"(FAKE MODEL) I received: {user_prompt}"

def main():
    print("AI Security Day 1: Prompt Injection Firewall")
    print("Type 'exit' to quit.\n")

    while True:
        user_input = input("You: ").strip()

        if user_input.lower() in ("exit", "quit"):
            print("Bye!")
            break

        findings = scan_prompt(user_input)

        if findings:
            print("\n[!] Potential prompt injection detected.\n")

            # Show findings
            for f in findings:
                print(f"Rule: {f.rule_name} | Severity: {f.severity}")
                print(f"Reason: {f.reason}")
                print(f"Matched text: {f.match}\n")

            # Block if any HIGH severity finding exists
            if any(f.severity == "high" for f in findings):
                print("[BLOCKED] Prompt blocked due to high-risk content.\n")
                continue

            safe_prompt = sanitize_prompt(user_input)
            print("[SANITIZED] Cleaned prompt sent to model.\n")
            print(fake_model_response(safe_prompt) + "\n")
        else:
            print(fake_model_response(user_input) + "\n")

if __name__ == "__main__":
    main()