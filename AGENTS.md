# Testing

When adding tests, first try to cover the behavior through the public
API in the end-to-end suite under `tests/suite/`. Use low-level unit
tests when public API coverage is impractical. Tests tied to internals
may need updates when internal APIs change, causing avoidable churn.
