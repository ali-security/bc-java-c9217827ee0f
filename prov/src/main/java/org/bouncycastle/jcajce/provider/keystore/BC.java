package org.bouncycastle.jcajce.provider.keystore;

import java.security.AccessControlException;
import java.security.AccessController;
import java.security.PrivilegedAction;

import org.bouncycastle.jcajce.provider.config.ConfigurableProvider;
import org.bouncycastle.jcajce.provider.util.AsymmetricAlgorithmProvider;

public class BC
{
    private static final String PREFIX = "org.bouncycastle.jcajce.provider.keystore" + ".bc.";

    private static final String BKS_ENABLE_V1 = "org.bouncycastle.bks.enable_v1";

    public static class Mappings
        extends AsymmetricAlgorithmProvider
    {
        public Mappings()
        {
        }

        public void configure(ConfigurableProvider provider)
        {
            provider.addAlgorithm("KeyStore.BKS", PREFIX + "BcKeyStoreSpi$Std");

            if (isV1Enabled())
            {
                provider.addAlgorithm("KeyStore.BKS-V1", PREFIX + "BcKeyStoreSpi$Version1");
            }

            provider.addAlgorithm("KeyStore.BouncyCastle", PREFIX + "BcKeyStoreSpi$BouncyCastleStore");
            provider.addAlgorithm("Alg.Alias.KeyStore.UBER", "BouncyCastle");
            provider.addAlgorithm("Alg.Alias.KeyStore.BOUNCYCASTLE", "BouncyCastle");
            provider.addAlgorithm("Alg.Alias.KeyStore.bouncycastle", "BouncyCastle");
        }

        /*
         * The legacy BKS-V1 keystore type writes stores with a 16-bit HMAC integrity key
         * (CVE-2026-59651), so it is only registered when the org.bouncycastle.bks.enable_v1
         * system property is set to "true".
         */
        private static boolean isV1Enabled()
        {
            try
            {
                // required if security manager has been installed.
                String value = (String)AccessController.doPrivileged(new PrivilegedAction()
                {
                    public Object run()
                    {
                        return System.getProperty(BKS_ENABLE_V1);
                    }
                });

                return "true".equalsIgnoreCase(value);
            }
            catch (AccessControlException e)
            {
                return false;
            }
        }
    }
}
