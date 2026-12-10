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

import java.util.Objects;

/**
 * The answer to one {@link AuthenticationExchange#step(byte[]) step}. There are four outcomes
 * and none of them is an exception; the reason is for the log and is never sent to the client.
 * (iam2 decisions 16 and 58)
 */
public final class AuthenticationStep {

	/** The four outcomes. */
	public enum Outcome {
		/** More messages are needed; {@link #getServerMessage()} is what to send the client. */
		CONTINUE,
		/** The client proved who it is; {@link #getUser()} is the user. */
		AUTHENTICATED,
		/** The proof is wrong, or the user is unknown. */
		REFUSED,
		/** The store can't answer now (its database is down); this is not counted as a failed login. */
		UNAVAILABLE
	}

	private static final byte[] NONE = new byte[0];

	private final Outcome outcome;
	private final byte[] serverMessage;
	private final User user;
	private final String method;
	private final String reason;

	private AuthenticationStep(Outcome outcome, byte[] serverMessage, User user, String method, String reason) {
		this.outcome = outcome;
		this.serverMessage = serverMessage == null ? NONE : serverMessage.clone();
		this.user = user;
		this.method = method;
		this.reason = reason;
	}

	/**
	 * @param serverMessage what to send the client next (a challenge)
	 * @return a step that asks for another client message
	 */
	public static AuthenticationStep continueWith(byte[] serverMessage) {
		return new AuthenticationStep(Outcome.CONTINUE, serverMessage, null, null, "continue");
	}

	/**
	 * @param user who logged in
	 * @param method how, for example "plain", "scram-sha-256" or "publickey"
	 * @return a step that ends the exchange with a login
	 */
	public static AuthenticationStep authenticated(User user, String method) {
		return authenticated(user, method, null);
	}

	/**
	 * @param user who logged in
	 * @param method how, for example "plain", "scram-sha-256" or "publickey"
	 * @param serverMessage a last message for the client (SCRAM's server signature), or null
	 * @return a step that ends the exchange with a login
	 */
	public static AuthenticationStep authenticated(User user, String method, byte[] serverMessage) {
		Objects.requireNonNull(user, "user");
		Objects.requireNonNull(method, "method");
		return new AuthenticationStep(Outcome.AUTHENTICATED, serverMessage, user, method, "authenticated");
	}

	/**
	 * @param reason why, for the log only
	 * @return a step that ends the exchange without a login
	 */
	public static AuthenticationStep refused(String reason) {
		return new AuthenticationStep(Outcome.REFUSED, null, null, null, reason);
	}

	/**
	 * @param reason why, for the log only
	 * @return a step that ends the exchange because the store can't answer
	 */
	public static AuthenticationStep unavailable(String reason) {
		return new AuthenticationStep(Outcome.UNAVAILABLE, null, null, null, reason);
	}

	/** @return how this step ended or continued */
	public Outcome getOutcome() {
		return outcome;
	}

	/** @return true when the exchange is over (every outcome except CONTINUE) */
	public boolean isFinished() {
		return outcome != Outcome.CONTINUE;
	}

	/** @return the bytes to send the client (empty when there are none); a copy */
	public byte[] getServerMessage() {
		return serverMessage.clone();
	}

	/** @return the user for AUTHENTICATED, otherwise null */
	public User getUser() {
		return user;
	}

	/** @return how the user logged in for AUTHENTICATED, otherwise null */
	public String getMethod() {
		return method;
	}

	/** @return why, for the log; never send it to the client */
	public String getReason() {
		return reason;
	}
}
