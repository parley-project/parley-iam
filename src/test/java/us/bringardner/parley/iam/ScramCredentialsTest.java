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
 *
 */
package us.bringardner.parley.iam;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

class ScramCredentialsTest {

	private static ScramCredentials sample() {
		return new ScramCredentials(new byte[] { 1, 2, 3, 4 }, 4096, new byte[] { 5, 6, 7 }, new byte[] { 8, 9, 10 });
	}

	@Test
	void formatAndParseRoundTrip() {
		ScramCredentials original = sample();
		ScramCredentials back = ScramCredentials.parse(original.format());
		assertEquals(4096, back.getIterations());
		assertArrayEquals(original.getSalt(), back.getSalt());
		assertArrayEquals(original.getStoredKey(), back.getStoredKey());
		assertArrayEquals(original.getServerKey(), back.getServerKey());
		assertEquals(original.format(), back.format());
	}

	@Test
	void parseRefusesWhatIsNotTheFormat() {
		assertNull(ScramCredentials.parse(null));
		assertNull(ScramCredentials.parse(""));
		assertNull(ScramCredentials.parse("4096:AAAA:BBBB"));
		assertNull(ScramCredentials.parse("x:AAAA:BBBB:CCCC"));
		assertNull(ScramCredentials.parse("0:AAAA:BBBB:CCCC"));
		assertNull(ScramCredentials.parse("4096:***:BBBB:CCCC"));
		assertNull(ScramCredentials.parse("4096:AQID:BAUG:BwgJCg=="), "keys of different lengths");
	}

	@Test
	void theKeysAreCopiedOnTheWayInAndOut() {
		byte[] salt = { 1, 2 };
		ScramCredentials c = new ScramCredentials(salt, 1, new byte[] { 3 }, new byte[] { 4 });
		salt[0] = 99;
		assertEquals(1, c.getSalt()[0]);
		c.getSalt()[0] = 77;
		assertEquals(1, c.getSalt()[0]);
	}
}
