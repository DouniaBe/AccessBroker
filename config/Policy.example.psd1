@{
    # Identifies the supported policy schema.
    SchemaVersion = 1

    # Associates authorized users with public keys and permissions.
    Users = @{
        alice = @{
            PublicKeyFingerprints = @(
                'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
            )

            Permissions = @(
                @{
                    Group              = 'group-a'
                    Principal          = 'team-a'
                    MaxValidityMinutes = 60
                }
            )
        }

        bob = @{
            PublicKeyFingerprints = @(
                'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA'
            )

            Permissions = @(
                @{
                    Group              = 'group-b'
                    Principal          = 'team-b'
                    MaxValidityMinutes = 120
                }
            )
        }
    }

    # Maps server groups and existing Linux accounts to principals.
    ServerGroups = @{
        'group-a' = @{
            Accounts = @{
                accessuser = @('team-a')
            }
        }

        'group-b' = @{
            Accounts = @{
                accessuser = @('team-b')
            }
        }
    }
}