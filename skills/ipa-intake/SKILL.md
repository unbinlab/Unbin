# IPA Intake

Inspect an IPA archive without launching its executable. Extract bundle identity, architecture, Mach-O facts, dependencies, encryption indicators, symbols, Objective-C metadata, and a bounded resource listing.

## Preconditions
- Input is a readable .ipa file.
- The archive contains Payload/*.app/Info.plist and its declared executable.

## Execution

Static archive listing and bounded member extraction; never launches target code.

## Cost and timeout

Low; bounded archive reads and metadata subprocesses. Timeout: 120 seconds.

## Errors and validation

Reject malformed archives; retain parser warnings; never infer runtime behavior from archive metadata.

Output SHA-256 and executable metadata must refer to the imported archive; all extracted facts retain warnings.

## Minimum test

Run against the authorized Ropes IPA fixture and compare stable bundle ID, architecture and hash.
