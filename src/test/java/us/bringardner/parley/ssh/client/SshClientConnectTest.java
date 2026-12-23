package us.bringardner.parley.ssh.client;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.ServerSocket;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** How connecting fails */
public class SshClientConnectTest {

	@Test
	@Timeout(30)
	public void aPortNobodyListensOnAndAClosedClient() throws Exception {
		int port;
		try (ServerSocket s = new ServerSocket(0)) {
			port = s.getLocalPort();
		}
		SshClient client = new SshClient();
		try {
			client.setHostKeyVerifier((host, p, key) -> false);
			assertThrows(IOException.class, () -> client.connectAndWait("127.0.0.1", port));
		} finally {
			client.close();
		}
		assertThrows(IOException.class, () -> client.connectAndWait("127.0.0.1", port));
	}
}
