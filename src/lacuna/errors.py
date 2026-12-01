EXIT_OK = 0
EXIT_USAGE = 2
EXIT_INVALID_BUNDLE = 3
EXIT_ANALYSIS_ERROR = 4
EXIT_FINDINGS = 10


class LacunaError(Exception):
    exit_code: int = 1


class UsageError(LacunaError):
    exit_code = EXIT_USAGE


class BundleError(LacunaError):
    exit_code = EXIT_INVALID_BUNDLE


class IntegrityError(BundleError):
    exit_code = EXIT_INVALID_BUNDLE


class SourceIntegrityError(IntegrityError):
    """A parser's source bytes no longer match the hash in the bundle manifest."""


class AnalysisError(LacunaError):
    exit_code = EXIT_ANALYSIS_ERROR
