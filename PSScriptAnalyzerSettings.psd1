@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # These are interactive console tools: colored host output is the user
        # interface, and every result that matters is also returned or written
        # to a report file.
        'PSAvoidUsingWriteHost'
    )
}
