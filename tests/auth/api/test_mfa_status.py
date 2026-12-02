URL = "/auth/mfa"


async def test_mfa_not_enabled_until_confirmed(client, verified_headers):
    await client.post("/auth/mfa/setup", headers=verified_headers)

    r = await client.get(URL, headers=verified_headers)
    assert r.json() == {"enabled": False}
