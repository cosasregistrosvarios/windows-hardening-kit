@{
    SCTPath = 'C:\Users\user\Desktop\h\SCT'
    BaselinePaths = @{
    Server2016 = 'Server2016';
    Server2019 = 'Server2019';
    Windows11 = 'Windows11';
    Server2022 = 'Server2022';
    Windows10 = 'Windows10';
    Server2025 = 'Server2025'
}
    BaselineValidation = $true
    HistoryRetention = 90
    BaselineProfile = 'Auto'
    OutputRoot = 'C:\Users\user\Desktop\h'
    DryRunDefault = $true
    AutoElevate = $true
    LogLevel = 'Info'
    DomainPrecedence = $true
}
