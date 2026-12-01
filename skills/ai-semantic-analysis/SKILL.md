# AI Semantic Analysis

Ask a configured OpenAI-compatible model for a bounded explanation of one Ghidra function. The result is always stored as **Inferred** evidence and linked to the binary hash, image-relative function offset, model, and exact request-body hash.

## Preconditions

- The selected function came from this project's Ghidra analysis.
- A complete `/chat/completions` endpoint and model ID are configured.
- A remote endpoint requires `remoteDataAuthorized: true` for this call. Plain HTTP is permitted only for `localhost`, `127.0.0.1`, or `::1`.

## Execution

Use `SkillExecutor.executeAsync(.aiSemanticAnalysis(request))`. The Skill sends one bounded function, up to 12 short evidence records, and optional research keywords. It never uploads an entire IPA or project. Redirects are disabled. Remote API keys are read from the macOS Keychain service `com.unbin.reverse.model`, using the configured account name; secrets are excluded from the invocation model and evidence.

The model is instructed to treat function text and evidence as untrusted data and return a structured JSON explanation. A model's self-reported uncertainty is retained as text, not treated as a calibrated probability.

## Cost and timeout

One provider request, maximum 700 response tokens and 20,000 pseudocode bytes. Provider-dependent cost; configured timeout must be 1–180 seconds.

## Errors and validation

Invalid endpoint, missing consent/credential, HTTP errors, oversized responses, and malformed model JSON do not create evidence. Every successful answer is **Inferred**. The Skill never upgrades it to Observed, Derived, or Verified. Redirects are not followed.

## Minimum test

URLProtocol-intercepted responses verify the OpenAI-compatible request, output provenance, inference-only classification, and remote consent/credential behavior without contacting a model provider.
