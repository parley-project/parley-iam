/**
 * <PRE>
 *
 * Copyright 2026 <A href="http://bringardner.us/tony">Tony Bringardner</A>
 *
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *
 *
 *	@author Tony Bringardner
 *
 */
package us.bringardner.parley.iam.registry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

import java.io.IOException;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.UserRegistry;

/** The initialize methods of UserRegistry: the defaults do nothing, and the one without an argument uses the default prefix. */
class RegistryInitializeTest {

    /** A registry that notes what it was started with */
    private static class Noting extends BasicUserRegistry {
        String started;

        Noting() {
            super(1000);
        }

        @Override
        public void initialize(String propertyPrefix) throws IOException {
            started = propertyPrefix;
        }
    }

    @Test
    void defaultsDoNothing() throws IOException {
        try (BasicUserRegistry registry = new BasicUserRegistry(1000)) {
            assertDoesNotThrow(() -> registry.initialize());
            assertDoesNotThrow(() -> registry.initialize("parley.mail.ftp"));
        }
    }

    @Test
    void noArgumentUsesTheDefaultPrefix() throws IOException {
        try (Noting registry = new Noting()) {
            assertNull(registry.started);
            registry.initialize();
            assertEquals("parley.iam.registry", registry.started);
            assertEquals(UserRegistry.PROPERTY_REGISTRY, registry.started);
            assertEquals(UserRegistry.DEFAULT_PROPERTY_PREFIX, registry.started);
        }
    }

    @Test
    void anArgumentIsPassedAsGiven() throws IOException {
        try (Noting registry = new Noting()) {
            registry.initialize("parley.mail.imap");
            assertEquals("parley.mail.imap", registry.started);
        }
    }
}
