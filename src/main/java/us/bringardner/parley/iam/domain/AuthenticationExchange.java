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
package us.bringardner.parley.iam.domain;

/**
 * One login in progress. The caller passes each client message to {@link #step(byte[])} and
 * sends back what the answer says. A mechanism that needs one message, such as a password, a
 * token or a public key, finishes on the first call. The exchange holds no thread and never
 * waits for the client, so a blocking server loops over it and an event-driven server calls it
 * once per message (iam2 decision 58).
 *
 * <p>An exchange is used by one connection at a time. Once a step has finished the exchange
 * (any outcome except CONTINUE) it can't be used again; a further call throws
 * IllegalStateException.
 */
public interface AuthenticationExchange {

	/** @return the mechanism name this exchange runs, as the client chose it */
	String getMechanism();

	/**
	 * @param clientMessage what the client sent; empty when the client sent nothing yet (a
	 *            mechanism where the server speaks first)
	 * @return the next step; never null and never an exception for a bad client or an
	 *         unreachable store (those are REFUSED and UNAVAILABLE)
	 */
	AuthenticationStep step(byte[] clientMessage);
}
