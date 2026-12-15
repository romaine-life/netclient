// Clients' certificates for the server's end of TLS (made once with openssl; EC P-256, good from 2026 to
// 2126 unless said). The CA test_cert_ca signs its own clients. Their keys are the tests' alone.
// The same file is in ix/netclient's, ix/serve's and ix/source's test folders.
#ifndef TEST_CLIENT_CERTS_H
#define TEST_CLIENT_CERTS_H

// The CA let in.
[[maybe_unused]] static const char test_cert_ca[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBnjCCAUOgAwIBAgIUGn9zh1ZpfZupqAr+3NwoCm5F4XkwCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAgFw0yNjAxMDEwMDAwMDBaGA8y\n"
    "MTI2MDEwMTAwMDAwMFowGzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTBZMBMG\n"
    "ByqGSM49AgEGCCqGSM49AwEHA0IABPQigAeSfGxY1wF7HlekR4Ew4N9JldEBDb+v\n"
    "5u8SPpbgSrnLJcDLOACbkKY847tCnu7XZsr9AVg6ScDDvx94mLijYzBhMB0GA1Ud\n"
    "DgQWBBQVGaKGKIM9TAJNUq4iLz6KO/S/ZTAfBgNVHSMEGDAWgBQVGaKGKIM9TAJN\n"
    "Uq4iLz6KO/S/ZTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAKBggq\n"
    "hkjOPQQDAgNJADBGAiEAiFZ1onjdygaPee0oZo7WCs5mcvYsEosEJzuUeNKgdqAC\n"
    "IQDcUakgQp0ghsSd4USy7TKpIXCRVJBqt61AmsAAURGcGQ==\n"
    "-----END CERTIFICATE-----\n";
// Its client, front-door: the one let in.
[[maybe_unused]] static const char test_cert_good[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBwjCCAWigAwIBAgIUb46Pjf4v/XFW9xuhg3cg8lmhjSUwCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAgFw0yNjAxMDEwMDAwMDBaGA8y\n"
    "MTI2MDEwMTAwMDAwMFowFTETMBEGA1UEAwwKZnJvbnQtZG9vcjBZMBMGByqGSM49\n"
    "AgEGCCqGSM49AwEHA0IABMBqLBuoM+teJOkCHLi8cNSQ3Z2hT4zg7XA2eC15g85b\n"
    "TzOhGeS1aTQW6IRC7Jpbw9bMPDpD0vTtQ1J/aUbv4iujgY0wgYowEwYDVR0lBAww\n"
    "CgYIKwYBBQUHAwIwDgYDVR0PAQH/BAQDAgeAMAwGA1UdEwEB/wQCMAAwFQYDVR0R\n"
    "BA4wDIIKZnJvbnQtZG9vcjAdBgNVHQ4EFgQUbmhYyI63INOSrhIVze/Ok86tyf8w\n"
    "HwYDVR0jBBgwFoAUFRmihiiDPUwCTVKuIi8+ijv0v2UwCgYIKoZIzj0EAwIDSAAw\n"
    "RQIgHx9ALRDee08R21ZrnlppHBr+/QlrkXi2vTkyiEoL+boCIQCgV6Lqo2FPl0EP\n"
    "B5xN93yjgL1D0BYwARY8QzwPD8Kv6w==\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_good[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgnVqDFxjJBuQje0wp\n"
    "psu7s7JbWJA2ZH+0B92cvf4O6rqhRANCAATAaiwbqDPrXiTpAhy4vHDUkN2doU+M\n"
    "4O1wNngteYPOW08zoRnktWk0FuiEQuyaW8PWzDw6Q9L07UNSf2lG7+Ir\n"
    "-----END PRIVATE KEY-----\n";
// Named for others, and as a pattern.
[[maybe_unused]] static const char test_cert_name[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIB4zCCAYmgAwIBAgIUGbUqCTe0hxa1dPGv8buOoAfuwZ4wCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAgFw0yNjAxMDEwMDAwMDBaGA8y\n"
    "MTI2MDEwMTAwMDAwMFowFTETMBEGA1UEAwwKZnJvbnQtZG9vcjBZMBMGByqGSM49\n"
    "AgEGCCqGSM49AwEHA0IABEAOC9dKjIbeMegvHWPERX3rAeY9HkNVM/w7+v2LRQ+o\n"
    "t1oYcB41dKfS+mhvoJdqR7zpferIERbT68NyauedILejga4wgaswEwYDVR0lBAww\n"
    "CgYIKwYBBQUHAwIwDgYDVR0PAQH/BAQDAgeAMAwGA1UdEwEB/wQCMAAwNgYDVR0R\n"
    "BC8wLYIJYmFjay1kb29yggwqLmZyb250LWRvb3KCEmZyb250LWRvb3IuZXhhbXBs\n"
    "ZTAdBgNVHQ4EFgQU+1Mdn+JgHL7etXVZ7guvcq4LYogwHwYDVR0jBBgwFoAUFRmi\n"
    "hiiDPUwCTVKuIi8+ijv0v2UwCgYIKoZIzj0EAwIDSAAwRQIhALeaM4JemcyZpBzq\n"
    "fMpYEx+7ure6DywQ/uCcWyOl8a4fAiAww6jgU6KOAEVN1C/nXepMcuv2ZKocqRXX\n"
    "Ilb6zMRteQ==\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_name[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg/ROm3pTGIjMc6jCT\n"
    "zaFun9JtoFenNeOC2UzJrWx8I2KhRANCAARADgvXSoyG3jHoLx1jxEV96wHmPR5D\n"
    "VTP8O/r9i0UPqLdaGHAeNXSn0vpob6CXake86X3qyBEW0+vDcmrnnSC3\n"
    "-----END PRIVATE KEY-----\n";
// Front-door in its subject alone.
[[maybe_unused]] static const char test_cert_unnamed[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBqTCCAU+gAwIBAgIUF55KgNZaqmHCOmXadMd4B2kMKwMwCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAgFw0yNjAxMDEwMDAwMDBaGA8y\n"
    "MTI2MDEwMTAwMDAwMFowFTETMBEGA1UEAwwKZnJvbnQtZG9vcjBZMBMGByqGSM49\n"
    "AgEGCCqGSM49AwEHA0IABC+aupU7Lj2qr3AYY5uxTeVAvz0QylBxE+VpZtk6EA/+\n"
    "qEyo3xIUBnV3SH/FeVc2EkbPqEegPCstOyJmR6Z8hIqjdTBzMBMGA1UdJQQMMAoG\n"
    "CCsGAQUFBwMCMA4GA1UdDwEB/wQEAwIHgDAMBgNVHRMBAf8EAjAAMB0GA1UdDgQW\n"
    "BBTBpniMpOLMK5UkKhth+XARZEj9qDAfBgNVHSMEGDAWgBQVGaKGKIM9TAJNUq4i\n"
    "Lz6KO/S/ZTAKBggqhkjOPQQDAgNIADBFAiEAn0pPBPnPjVTu8N76Rw+X8gEOAthb\n"
    "Pu2jT+DSHX0rvsYCIAMrFJcqUNXbepIVSVM+tdMtlvZ/NhFHHkHww8QfhPW+\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_unnamed[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWdbJyTVSzgEY2bZc\n"
    "NXmi3QpYVI+CjdtiDf/LK7ot3XyhRANCAAQvmrqVOy49qq9wGGObsU3lQL89EMpQ\n"
    "cRPlaWbZOhAP/qhMqN8SFAZ1d0h/xXlXNhJGz6hHoDwrLTsiZkemfISK\n"
    "-----END PRIVATE KEY-----\n";
// Front-door as a URI and an e-mail address.
[[maybe_unused]] static const char test_cert_uri[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBzzCCAXSgAwIBAgIUXdlhNwMl82MaU0KXnCRK7EWgsNswCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAgFw0yNjAxMDEwMDAwMDBaGA8y\n"
    "MTI2MDEwMTAwMDAwMFowFTETMBEGA1UEAwwKZnJvbnQtZG9vcjBZMBMGByqGSM49\n"
    "AgEGCCqGSM49AwEHA0IABCFyqJoxMwwlnnuqiKh8ejCI8PMM8hbgHitL8cocEKLf\n"
    "/B4RJW19wGQy5OTA01/Iw6jULv8EqwJ/BP51z2NuFwejgZkwgZYwEwYDVR0lBAww\n"
    "CgYIKwYBBQUHAwIwDgYDVR0PAQH/BAQDAgeAMAwGA1UdEwEB/wQCMAAwIQYDVR0R\n"
    "BBowGIYKZnJvbnQtZG9vcoEKZnJvbnQtZG9vcjAdBgNVHQ4EFgQU3Ktsqbz6k9/Q\n"
    "KZvSdCpHd5Xl3AQwHwYDVR0jBBgwFoAUFRmihiiDPUwCTVKuIi8+ijv0v2UwCgYI\n"
    "KoZIzj0EAwIDSQAwRgIhAN+VGwkHmTBsG7O8yEFujiy5H1fgPwLP0e8ywLFJWm9i\n"
    "AiEA5IT5o90UF54ZxeCDYWvRW6mUzA2utVWduCQzQfnLtno=\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_uri[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTjQoReJCDodCpBzk\n"
    "6gSTb9I6IfUoBefSGj3R0wfavp2hRANCAAQhcqiaMTMMJZ57qoiofHowiPDzDPIW\n"
    "4B4rS/HKHBCi3/weESVtfcBkMuTkwNNfyMOo1C7/BKsCfwT+dc9jbhcH\n"
    "-----END PRIVATE KEY-----\n";
// Out of date since 2026-01-01.
[[maybe_unused]] static const char test_cert_expired[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBvzCCAWagAwIBAgIUV3PcRgnsutEhad2kB+jdWC0UWhswCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAeFw0yNTAxMDEwMDAwMDBaFw0y\n"
    "NjAxMDEwMDAwMDBaMBUxEzARBgNVBAMMCmZyb250LWRvb3IwWTATBgcqhkjOPQIB\n"
    "BggqhkjOPQMBBwNCAAS3CxTEpJyXht2Kkganbo91cd0EnTzxNC8zrVWrEBQPSx7Z\n"
    "Rm6EjFF/2LPkHgNzQh4zXRDr35u8nAw9SIoI3SMso4GNMIGKMBMGA1UdJQQMMAoG\n"
    "CCsGAQUFBwMCMA4GA1UdDwEB/wQEAwIHgDAMBgNVHRMBAf8EAjAAMBUGA1UdEQQO\n"
    "MAyCCmZyb250LWRvb3IwHQYDVR0OBBYEFJCwlSyi7arwu4SLXB5UdqrMC6qyMB8G\n"
    "A1UdIwQYMBaAFBUZooYogz1MAk1SriIvPoo79L9lMAoGCCqGSM49BAMCA0cAMEQC\n"
    "IEVJx+t5y1gjv56Aa7tuH3IT8+tdlZ828yduIoASI5WKAiAjjkn/X9EqiozZWOVd\n"
    "YDMHcckMZMTuSr+KJHMDl633Yw==\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_expired[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGMGFDn446H3UnZdI\n"
    "lPNhDIc30ag4toUjKAUcf4Hh9OahRANCAAS3CxTEpJyXht2Kkganbo91cd0EnTzx\n"
    "NC8zrVWrEBQPSx7ZRm6EjFF/2LPkHgNzQh4zXRDr35u8nAw9SIoI3SMs\n"
    "-----END PRIVATE KEY-----\n";
// Good only from 2125.
[[maybe_unused]] static const char test_cert_early[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBxDCCAWqgAwIBAgIUA/i9UmYCrGJNStFHAFQMVnBN32EwCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAiGA8yMTI1MDEwMTAwMDAwMFoY\n"
    "DzIxMjYwMTAxMDAwMDAwWjAVMRMwEQYDVQQDDApmcm9udC1kb29yMFkwEwYHKoZI\n"
    "zj0CAQYIKoZIzj0DAQcDQgAEg6IIRGyAYf3248vkwdm9KqxCobf7Hc6VpC0h+71O\n"
    "EB14KSjFOiPZTw4qg1imJS7o01oGzWEIJx7CPMyyOXpKh6OBjTCBijATBgNVHSUE\n"
    "DDAKBggrBgEFBQcDAjAOBgNVHQ8BAf8EBAMCB4AwDAYDVR0TAQH/BAIwADAVBgNV\n"
    "HREEDjAMggpmcm9udC1kb29yMB0GA1UdDgQWBBRS0Q8EREv/8x7hO3Kw/kjqbmTB\n"
    "7zAfBgNVHSMEGDAWgBQVGaKGKIM9TAJNUq4iLz6KO/S/ZTAKBggqhkjOPQQDAgNI\n"
    "ADBFAiBcAev+rlDlaPRVJBHROoVdbUceAaT+cERq1XGhSR2dmQIhAKCoEg6fPHB8\n"
    "O6mB3Ofqs7GePkbS205GrwBZowfSgAop\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_early[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+z7ElNpoKjg6XeNk\n"
    "gxxRfZzGRDbzNw3Ig2j5G6j3HPuhRANCAASDoghEbIBh/fbjy+TB2b0qrEKht/sd\n"
    "zpWkLSH7vU4QHXgpKMU6I9lPDiqDWKYlLujTWgbNYQgnHsI8zLI5ekqH\n"
    "-----END PRIVATE KEY-----\n";
// Front-door, from another CA.
[[maybe_unused]] static const char test_cert_stranger[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBujCCAWCgAwIBAgIUIH8EMyCPdC/yA+g0Diefw23Ev1EwCgYIKoZIzj0EAwIw\n"
    "EzERMA8GA1UEAwwIb3RoZXItY2EwIBcNMjYwMTAxMDAwMDAwWhgPMjEyNjAxMDEw\n"
    "MDAwMDBaMBUxEzARBgNVBAMMCmZyb250LWRvb3IwWTATBgcqhkjOPQIBBggqhkjO\n"
    "PQMBBwNCAAQvrCkiEGqAGGfakEDzovCP9DbQ0CrfE4VwvwQlAYbWSP+dhYBynN5n\n"
    "YpMnCLUlNFGfSab9CeGOJJDJIcVfUKbbo4GNMIGKMBMGA1UdJQQMMAoGCCsGAQUF\n"
    "BwMCMA4GA1UdDwEB/wQEAwIHgDAMBgNVHRMBAf8EAjAAMBUGA1UdEQQOMAyCCmZy\n"
    "b250LWRvb3IwHQYDVR0OBBYEFGLuQiJHkoo/E6ynWSAKGFSnlB4GMB8GA1UdIwQY\n"
    "MBaAFFpz1z5/q4yxFdJUuoJgOZnUVcm2MAoGCCqGSM49BAMCA0gAMEUCIA008i/8\n"
    "qObWLwh88d8/mQkLcl41vkEkESbcEF08e0KFAiEAlPsdgql9C7PiMdBlJm0O8haS\n"
    "1QY3UQ4n6Fz2sg8il7Q=\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_stranger[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTCHzpxKSVAQ73E7s\n"
    "T16edjKUT4fHOJ+rYccVljFZssehRANCAAQvrCkiEGqAGGfakEDzovCP9DbQ0Crf\n"
    "E4VwvwQlAYbWSP+dhYBynN5nYpMnCLUlNFGfSab9CeGOJJDJIcVfUKbb\n"
    "-----END PRIVATE KEY-----\n";
// For a server's use.
[[maybe_unused]] static const char test_cert_server_use[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBozCCAUigAwIBAgIUH2wesq46SMtp4G7Bo9lzgHM58RQwCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAgFw0yNjAxMDEwMDAwMDBaGA8y\n"
    "MTI2MDEwMTAwMDAwMFowFTETMBEGA1UEAwwKZnJvbnQtZG9vcjBZMBMGByqGSM49\n"
    "AgEGCCqGSM49AwEHA0IABHadADnXTqHG8FX1VBtDhwZC5+589Hm/GbX3lJxPUijL\n"
    "2x+8Rt/2Bb71Yca5qLKjf8eDkzg4sr79qe4ItRaEc0ejbjBsMBMGA1UdJQQMMAoG\n"
    "CCsGAQUFBwMBMBUGA1UdEQQOMAyCCmZyb250LWRvb3IwHQYDVR0OBBYEFPzWa1Ze\n"
    "LRVdXTDNa1Zn+eymQhnFMB8GA1UdIwQYMBaAFBUZooYogz1MAk1SriIvPoo79L9l\n"
    "MAoGCCqGSM49BAMCA0kAMEYCIQCwtzIxunlK7JjsWfnQPBCH7ZAl3+UsVqioek1k\n"
    "BA3W6QIhAJZg4PMxnPj91mDgsuzYCuWt8FZIcZIdQyJDbJMQ5eQq\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_server_use[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgrGDVxD0oUWln6GEb\n"
    "ceCPCzeyzggXRQHsQfQXck0Tra2hRANCAAR2nQA5106hxvBV9VQbQ4cGQufufPR5\n"
    "vxm195ScT1Ioy9sfvEbf9gW+9WHGuaiyo3/Hg5M4OLK+/anuCLUWhHNH\n"
    "-----END PRIVATE KEY-----\n";
// Saying nothing of its use.
[[maybe_unused]] static const char test_cert_any_use[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBjTCCATOgAwIBAgIUNQuN6CRLpByq1sjs7xPCYXOIytMwCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAgFw0yNjAxMDEwMDAwMDBaGA8y\n"
    "MTI2MDEwMTAwMDAwMFowFTETMBEGA1UEAwwKZnJvbnQtZG9vcjBZMBMGByqGSM49\n"
    "AgEGCCqGSM49AwEHA0IABFAL/WZUgp8SkE9nOrhGlZxvr/J8aFpLZl0fyICR6YWP\n"
    "sVRK3Diqg3KhbLvuTRZ/8iEKnbvcMXJ+JJGWVDuY+bGjWTBXMBUGA1UdEQQOMAyC\n"
    "CmZyb250LWRvb3IwHQYDVR0OBBYEFAc+5iY2/vK0ybNN7GqlaDWCpiLDMB8GA1Ud\n"
    "IwQYMBaAFBUZooYogz1MAk1SriIvPoo79L9lMAoGCCqGSM49BAMCA0gAMEUCIQC1\n"
    "Smmk96tW5oFoOlNpe6nD6Nh/BBlaXcZiJvUFGyTLjwIgbYdoiSyYssZFImCfGMLE\n"
    "18k8LLtBf0jS+t7QASsW+SM=\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_any_use[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgz2WHoSl1ToCGHp/N\n"
    "sXnmDUd7BdecBQRu/IXrQaTohWOhRANCAARQC/1mVIKfEpBPZzq4RpWcb6/yfGha\n"
    "S2ZdH8iAkemFj7FUStw4qoNyoWy77k0Wf/IhCp273DFyfiSRllQ7mPmx\n"
    "-----END PRIVATE KEY-----\n";
// From a CA that the CA let in signed, shown with it.
[[maybe_unused]] static const char test_cert_below[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBuDCCAV6gAwIBAgIUemK/QYHylPlG0yZc06CoodQnkuEwCgYIKoZIzj0EAwIw\n"
    "ETEPMA0GA1UEAwwGc3ViLWNhMCAXDTI2MDEwMTAwMDAwMFoYDzIxMjYwMTAxMDAw\n"
    "MDAwWjAVMRMwEQYDVQQDDApmcm9udC1kb29yMFkwEwYHKoZIzj0CAQYIKoZIzj0D\n"
    "AQcDQgAEvuB7qwaEyHc0MgFXMhRLQRSYp9PaVM2N+GmqNru/DCH92EKFAWR5v0d1\n"
    "Ca6DgXnWqkujyyUP1Xh+j47DFDe3sKOBjTCBijATBgNVHSUEDDAKBggrBgEFBQcD\n"
    "AjAOBgNVHQ8BAf8EBAMCB4AwDAYDVR0TAQH/BAIwADAVBgNVHREEDjAMggpmcm9u\n"
    "dC1kb29yMB0GA1UdDgQWBBS6QhSCnsJWEI8AzCAohMGPtMH//zAfBgNVHSMEGDAW\n"
    "gBS74e9GKxPJWyWr+QGeZRrPpPP1gTAKBggqhkjOPQQDAgNIADBFAiB0/vFsjbxn\n"
    "oeK+HfRxcp6TrKDsasPXPlvbFbMwr2qUcwIhAM5tX66J2LBUp0RduTyTfv6ma3bw\n"
    "aR8px3m6HFbCuKgm\n"
    "-----END CERTIFICATE-----\n"
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBkjCCATmgAwIBAgIUCctSZlg3/jO7stQyXtupzL6dw9QwCgYIKoZIzj0EAwIw\n"
    "GzEZMBcGA1UEAwwQaXgtZnJvbnQtZG9vci1jYTAgFw0yNjAxMDEwMDAwMDBaGA8y\n"
    "MTI2MDEwMTAwMDAwMFowETEPMA0GA1UEAwwGc3ViLWNhMFkwEwYHKoZIzj0CAQYI\n"
    "KoZIzj0DAQcDQgAEphHj0Nd7oY28dFrtYNprFhzSIiWqOGz5ZvqW9IKA9Si9Kuf0\n"
    "CZqre6XfAIANJVnEWNQgRdqj9h2BXgNbyh0oQKNjMGEwDwYDVR0TAQH/BAUwAwEB\n"
    "/zAOBgNVHQ8BAf8EBAMCAgQwHQYDVR0OBBYEFLvh70YrE8lbJav5AZ5lGs+k8/WB\n"
    "MB8GA1UdIwQYMBaAFBUZooYogz1MAk1SriIvPoo79L9lMAoGCCqGSM49BAMCA0cA\n"
    "MEQCIAq1sbIlsSNk/CzwVEZ1Suim5OJATnBci1UYoCRZ8ozpAiAwoU0dc64kE5o7\n"
    "gnx28y/KX91V6rcjeq/0uhNiABPOTg==\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_below[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgOadLLsy2OgkqrCiQ\n"
    "aN2e5fbZw7qE3EK3gknMqYUqja2hRANCAAS+4HurBoTIdzQyAVcyFEtBFJin09pU\n"
    "zY34aao2u78MIf3YQoUBZHm/R3UJroOBedaqS6PLJQ/VeH6PjsMUN7ew\n"
    "-----END PRIVATE KEY-----\n";
// Front-door, signed by itself.
[[maybe_unused]] static const char test_cert_self[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBrTCCAVOgAwIBAgIUDiQee8ryBI4uRRW6AC2Ynn+2Sn8wCgYIKoZIzj0EAwIw\n"
    "FTETMBEGA1UEAwwKZnJvbnQtZG9vcjAgFw0yNjAxMDEwMDAwMDBaGA8yMTI2MDEw\n"
    "MTAwMDAwMFowFTETMBEGA1UEAwwKZnJvbnQtZG9vcjBZMBMGByqGSM49AgEGCCqG\n"
    "SM49AwEHA0IABA9W6Omm1mZLGVrhh+jkpdpv9ivqO1qgNkvv1A8R68gu/8o/AVq1\n"
    "jteMRl6O43P3WsIMhrc0VkeLN8RUfPyC+k2jfzB9MB0GA1UdDgQWBBQ04t8Km1ug\n"
    "ZDijagXTch4KccccoTAfBgNVHSMEGDAWgBQ04t8Km1ugZDijagXTch4KccccoTAP\n"
    "BgNVHRMBAf8EBTADAQH/MBUGA1UdEQQOMAyCCmZyb250LWRvb3IwEwYDVR0lBAww\n"
    "CgYIKwYBBQUHAwIwCgYIKoZIzj0EAwIDSAAwRQIhALH31ACWcDpG8tvgX/H4uJWb\n"
    "qJEebh0dOPGOgUt8A/Q3AiBDRg2k49/1zq0l03cOXfdyLxheBg2JWMf0wA2qQdjo\n"
    "zA==\n"
    "-----END CERTIFICATE-----\n";
[[maybe_unused]] static const char test_key_self[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHELpx200b/v1x1JE\n"
    "7CWrOaAcN84fnGrIH6DlZQkt6SChRANCAAQPVujpptZmSxla4Yfo5KXab/Yr6jta\n"
    "oDZL79QPEevILv/KPwFatY7XjEZejuNz91rCDIa3NFZHizfEVHz8gvpN\n"
    "-----END PRIVATE KEY-----\n";

#endif
