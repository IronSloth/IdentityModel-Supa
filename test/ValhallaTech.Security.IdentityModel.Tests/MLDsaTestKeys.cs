using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Gives one fixed ML-DSA key pair for each algorithm, so that a test can use a real key on a system that cannot make one.
/// </summary>
internal static class MLDsaTestKeys
{
    /// <summary>The seed of both key pairs: the bytes 0 to 31.</summary>
    private static readonly byte[] s_seed = [.. Enumerable.Range(0, 32).Select(number => (byte)number)];

    /// <summary>The public key that belongs to the seed, for each algorithm.</summary>
    private static readonly Dictionary<string, string> s_publicKeys = new()
    {
        [SigningAlgorithms.MLDsa65] =
            "SGg9kZeOMes93biwRzSC0riKX2JZSf2PWKVh5pa9TCfQWzjbsu3wHmZO_YG-HqiTaIzmiqLVHFlY-LvG606J7mfSwDIJVNVyEsrH"
            + "Ip_x1urwOSi9UVEfjYjYR3NsfeJzDVl45UEHExYJeIZ3Eb9VOaC_xMNQwr5XK68O4uL7Fsz-oIAo2ZrEmuu3WTfdzhEc2rYv_zzq"
            + "i6IjPR5W-8XFoecm3mP63SrwFrEZF3-j2XGi2Sdxc_zlW2d0WvC3wh1Zfb65Pmoy80HEmlqL6eglCI0fKqRRVdbIrhU2fk6wA7j9"
            + "94UQcZSXOfn_8JAj6vRRBNKoSkWQbu1GcaRNwo0nmHu1XfaenoVh9hqApyaZUDhl_tm37nKo4XoZxAgUT0spr-9wMcOm2FcWELQs"
            + "n0ISRaiPGX4WgSsDEVm2W5aH5bPpNMUiWumKebpz0rOZ1zUQ7_rRnlO4RQ8LqPzhAS_ZjSYKdKqqE_riSaAGscNPW6C4gvJjeCIv"
            + "s28ig8JD8P_rXxu0FKCnDVXj1ApWtsvIiuHwO3sogtmN7qKOFFyd7f2OrxzvLtlKiwUPiWT0bR6g0MKkPg3aYYKtv09u0XW2dCJX"
            + "hZvyLzpBfs8fnYkxe15TnVh68WueExPgRRT_pkuos_8rgyH4gRyz-wIsj2ROcKS4Ci-_7mBKu3N5CR6o5sXHTfwCg2ZrQMB5OHAC"
            + "ggShNr9dqVaOt5jTSQOL2wwR4DRF54R8tQacdc8orGAcd5nZWCEN28siblGv758d5HsHOHPW0_l0Vr7eCFCC50opiyzUj0swkxVf"
            + "NmyPpgHGr4WN-jLAhJGyopiH-QM1lJpdbtqmeYgqOpXWv22XCiIfS509jL84SvgarJXisylOBHiayDcnpdwEVZ-Wr0HYoFNRb-7u"
            + "vFJ0brarKBngkQhxDYNfAR-mMGWHKtM01c3_srIxBQfpL8mTrjF9qX9PMJza8PZ-2Z2QIVV2CDhJ-VOyRtf-2z_bZ2eYUKWtQE5k"
            + "FH-3z09q7d0Fr7S4NJaNH-iAFJYNzl2UIjZSbhKkeNaeX75pcDELMIwGhFAYz8eyq0MKE6axrHuwLMy7PZEawvEQaGE_vgKb_c4C"
            + "z1zTiVDtcsg5RO37x1YVr4f4ZMBR88VUVsVBKGOkDAbR2rVivf8FcbjTw5F7vTAIgLul6Zgjm5X6kbfWQW1POYs6280wmD7TWStN"
            + "nvfUI2_QD1DZiqU6I1rEFycg932WFyZymAz-j_elpwJ4PtwroxsiWQFaES_H9GipwvlGQDkALTDvZ4tMt5i8EWIWv3qafBi6A7e1"
            + "j9B1FdMRUEnTYUvnoH50QwB1DfHSxYdTOJBZ6vw9eFzN0xwHZIvtwDpcO4rUbQZNWcE9VzdHKfxOKVNi4qUZEgRTBCi8FSKvoo_1"
            + "_hZV4wTKW8jCetDgxqOd1N8olWwUs4zJNoLO_kArvV6C0pxGTkTrXTe0j8Vo3-DMbo4WuuoF5RNVkPGSlOc-g2ewIW27gVAwud5V"
            + "kT8IA5xCNRxZ5VFd1a-OCJoV5iXo9t7mOThsRkl9eiYyiHdN5YGn3pYptBtEJBQfl4-4MxII797DxuDeObxXBj89zWxHA3PAiJHq"
            + "KcvHzG1kg7iIkIOs6GqntRscLP5uKtGNl842-8VupC-ul-anrBFIZEeMNm3x67HnsRqQmFBP1Zdb3x9J3HAAK2PBc5qdJj-61Ac_"
            + "ap9sK4r0tMMyoQOgz_pd7rLQYso8IV_TYAJr58UWT0pEJO90lIgE1m9GSHcyyCAseVR4ZHtOpx1ifAhgJMyjVKQfCHezjxmzd0rS"
            + "CVyNpTsGniHHauLSAH4WcZ7UAIDTNPfaUun1pZkEOcrwg6lbgz8CrRCgjBptDyYMAHKFvUovR3A6Wu9GUofSU7GKwiUUMWIQ_1Zo"
            + "FLEPh6KT1vGZ08OVmZDQwSaLT1DV-fzvu_I3vQwouAGC1mWXQfFPEL-7IbuhKrYgqiOW9WwGhrTqkBeZAiQhay_orXbEqRSO75qG"
            + "o2Naaqd7wdz7b7pZp339qbdTDcDKhkjI2XNzjgG6uPCLSQXoSqRkG9YCQQzZdSAmXy8jHys14V6y-gTSvZTVp3q68eDhYQEKmQCH"
            + "9bRuqYiyvAUS_aD6kj2t1sRcUwHQlINnMmW1qy4Q9LpSD2u61WSlw9Xie9sID30g4TKWoxgZVMOcZJyUPr4X31wfeq4Kj-EmxHdY"
            + "Wl1NZIoNAItq9ejNMb5pqSltTz_SXthvIh5Lk_ZfWSmWdTNiS5I1dQwwcHVQtYU20QmnExxaW75KVxVWfBJTSux2YHYe67n64okc"
            + "d0WJuA5WatVX3e9zZxlrcifqmHDvCd3-x51rkxmmh5tSBddr96ulrPM6-1nRf8VOaDg9a-Wgjptm2lPc3gCLspS4WCvRMs3MSZWf"
            + "28IeUnIYgMitA1LHnwOkO72ExM39xsUpAF4efNmjSacWijVWm6XeqBiWjVqRRmvW5k4gv2JBcZivxOgcKN137UAoIyOYtS-96GvI"
            + "T0dbkBZxDOKqvBGga026yQHsFs82XKPy1TgTlIppOg-T55xGyl1abco9KMpQrRi9E_ylUFndmxhfefnEcZak6BshBLxGCgUeAvLo"
            + "RE8",
        [SigningAlgorithms.MLDsa87] =
            "l5K87C8kMGhqgvzPPC9f9mXncderQbkCWM-n6Q7JcSSnOzI7m6Iatk12fEM_WlIe_-GPhuRqGIlSxEZ-BItynn_E0RXn5I2hiW1f"
            + "4RmxDc3e9iyzB5VAdLQjNuUoNt5h2pQfjTfqaKyBBvq-GQcGea9gCFNxIPcHk7jqnMDm57e0yaXHQhxg8kRRuh6TPbGi7hbHlVny"
            + "Gz0bgwWFCqQq-7E_H01bn0g1-dh9_OsWLQ70p_3Ey6F0PNHIe7SWfaFsyHZLZWnfjuW9y__ppOBXSOb98iWvnk7rd3O2Lo-F-bVr"
            + "VIlFVRhE-9iYBqSsNpvtLSVhAPaIpq1eCnCYJtxESekeI8VQbmQjYe9aMTcS95vEsxhoYcqFpLqxfn-UPRuKMzqjrnzha0QNYBj5"
            + "4E2vVyXH8ak_rRpaJ7Z4lb0kmqkWhd4grzLIt-Jox_lod9DIUAETWk8KjxuCZPpuvlo0nYrsrRoWKZzPL9nHuFus4s7TqhJ2umHu"
            + "eO1-XKW2fN1FipNUAw5qu7q_VqCiMW_snbqDtR1C_TFn8eD5CFXVxmUJshAmXcHlTsRLQ7p8-a7xGLRNgJEs51FmpmUeEWzr5JIp"
            + "pwYsCZMfcavSKT929-_DIVupeAADfljkcL27tDwbBDnq95xU2TtEqsnv6fvhUYdM-ypky-4ozEwP53deXYcPHALlsuPFAEyZXyTJ"
            + "t3nLdTonfQ5x_UJetrwspWzhKdtR9wdA8x5jl2tQxzEul5fXjFsawkpfo0fMkW4Kg_XDtnXNMLgeP6ELk0ROBzl1cczpiyjaUduQ"
            + "VrxyjFsLEYHi-9OHtMeasaX-_s43Fnr3ct2tFOtMOYLaWlnQ6esXPsYxUJEXACejq172qhKcuFhXJ7k1iihQHXE6cvPx2zFxQob5"
            + "tkCAE68GBF11WS_At91Hxz7Zx1sR6dfGn3yt_DKAqQYsUnPEO-HDT4dEiGTOp7XJfW0y9ZvV8lOEZTu1xPqkW-qLiUAoQ-ZFtrkm"
            + "nivZiN2ssDMyj_sGBFD33wgAU-aWmyUeh17Owyz8WShA1pq2mnXgazecU12VJmsIL08JyTFiszsNn3MHpOqqUhBEN_7Wb47j6rvU"
            + "XWeyWoEz9JZGi1K6_9v62T7vGpgYteQuxyJ4ij2NNSn8d30rpXCAHfrgHsiDAoN8H7ngNVcnZF7hBGw_kV9q6C2tT7awNWpGUY_8"
            + "g0FVw7T-ba-mzIpcz1PHOghJ2NRPfc9ydU5w4bfftEe7TvSdGnGPYXG7ziAJUODOkmEGsVGj6HHVzklzG9ZlCpsMqXLaHF8TbUSC"
            + "DqY4PAjzs4TPIzjnicUT9hjMVpSm8M7hBFEeHtfF8joev9ig24QkVTJAFW2_YigxsMZD0cVRtvP3qY0puFwt4Fpl-mFe7hZJW9kH"
            + "N2chFbU-kcXZACjPPxqTlToVPeU7RAhOnM_2tzZpOSba7-uy13qlrWibkvMWhmad8W0XFcxY96LPty3RpR6S-CWZOnQCK-fp62BU"
            + "ZURXCU0Uko8gIV57IirFa1GtvsjYvbaYOXmn46IbRLXRUYypfQtRlfUe1qJDUMiXR-Ht6lG0SOPpFHBUzpJ4c8kNs5TYaIjgff8X"
            + "dZPW954VIwIgSusDviOGrz4kB4vQKLFon14UfJ9FLIzrAuxZzJ22OgNXbO6v6YI5AjiX2gI2YwpTwN5_Q1oZhpeS-rNue55jV2Dw"
            + "kGnmQy5wADWsKgKHn_8KHhvsUiBHGT2U613x79U-6hFEyniUCFL17JcnkEs2bt5PXi0zH61fwoLqLEfpIxQnccPddahzV0h975nl"
            + "8Y6dntYjwXXQKIjFH4LAeoDVRxazw8K9vi6fCpu6rr601Sk2h2QG9cAOjku9Cl7AV5fmIHxatsiPGmiEIb0FoRT0194qwkH6Dovt"
            + "_0f3Yt3L6qkQBPjTHoUJXIEFSZStOCbjRLqWBAgQ_Asq0d5Iz63gAsYuWkmgcxqzg0S8FjbfFr9gfVaFXlbWhAA8cY5LrZ5aCZl5"
            + "_N3uscSnd2zTejQXyw4YTinvm8DodHW6ZjvgngCrVi63wPcWX5aam0JBQZjM8b_yosjWiaQU7OdmKSdmVonpTblh667FYVy8GniV"
            + "xoUayWFDL_ERjUYH0y753HMtUTM75LTQ4w3ep4TsqL5H50G-nBljHcRwpS703BOk82M_1DTXh8Fwl3tBffWY4dDd5Qa7cdbwvBfs"
            + "cOOwPNwZZcs2mT9jOwRy5Q0JI6xsZv3x0-ZFnMEh8PX5TQnp289daQ4jIzg4oLrLfGONGyZQpDCM0XG2hVEm0dpnKm7YWo14wob7"
            + "VvSrPSFJdSgEXGMmLIpCry-YAsU7e7i-KOeP4LXORfu3oa8aOyio2Ut4kOPIguObyY6fCtdgJb8N0vACmOcUGiJrPXzuQU9gTR4L"
            + "pU0R1f5YvM6mrXetLowcqs8yRZAUt7kQAbHvqK0XKlI_uONltXcSG_n9iKLGDCHoIde2rLR6WpleQMrO1cIjuP5t5eGOnS5Yk67-"
            + "u3quf_GhRiYOLxEOk5UoIToAJaOOx5qryGGyXrxQmkZ0wTKqrLfgFG8U79Ec_K9Mqk93WnFs4yXgpDWk00nXILzxN0UK_EUEb8Gh"
            + "-DqdMpd3pwhOSq2ucSLOlwBZMFKOs8f38RKbNyiHo3EVWjuiAaJcvx3LZOfN7gksMUH7VVD-PQ3YLocOV4srRlAIGBE7j2Vpdzxn"
            + "c4W2mkK3fcunrP_ZX9RFLiOqodN-HaIVHqZY1Ao1lrJ6yfgSncbPBkN3JiS1n09GEjDfRxyiYIfDlC1cZoffYIKDWTWj-Hy3YrDD"
            + "sdDdpKZTOWW-8be4KS4lTAFNCQ_thXxEwYOcaUwKZOP62QoR9TRyK27hV08uFJ1V10TeSIcCTghRFDHAYnUOFsdKufMkLy2z_7Eq"
            + "jWEH-qIp1vY3OwfzbTkys72wTBndZOrdf5PDxWTDWKHIHc8cnDHlsGVo-XVEwX3BVpjFyziYOpr8Qng_qnc6UsnYJgaQvp4xVqpb"
            + "wVCd6j9pWHaVzW_xcrqD5qbYp9a767vNo2cnMZg_ibxYMdw3w_PFxW-sxpfzyyC9Xbrb1wLlSESsL2JpAf4Vnbk9_Udz2P5zViuE"
            + "bB_IVtGAJ2KEDrxy15iL3nXLynDTGdMs4MwCU7sq1FVyPuDH9HNs5uZmXFrKMqSBxTg5vCWRZ7AT0EIzle65qq7jIGFJp9VQ1n_F"
            + "_f5Kilw10lELZkN5q49yhVoq9Hq84qYyBI6vieXLSojevFOllRA6zOTxz_GKz_B6_h61cWqh5AtjE0w6OulXn6h_UVvgk8LSnbbW"
            + "tlyTZh4AY2tZJwTQk8xnFsI0LrGFPUjIXGOsiihURix7d-fjvR6sW8oo_6oAtdNJ-KVHrYdblqjCspEMkwEwmj-ROKVpMRH1WzwA"
            + "nKlHw538gtmOscqkqcvohfeG-oblW-BiIi-LqQqXQHMyazEhKuzgo0pg",
    };

    /// <summary>Writes the public key. It has no <c>use</c>, so only its kind and its algorithm say what it is for.</summary>
    internal static JsonObject Public(string algorithm, string keyId) => new()
    {
        ["kty"] = "AKP",
        ["alg"] = algorithm,
        ["kid"] = keyId,
        ["pub"] = s_publicKeys[algorithm],
    };

    /// <summary>Writes the key with its seed.</summary>
    internal static JsonObject Private(string algorithm, string keyId) =>
        Public(algorithm, keyId).With("priv", TestKeys.Encode(s_seed));
}
