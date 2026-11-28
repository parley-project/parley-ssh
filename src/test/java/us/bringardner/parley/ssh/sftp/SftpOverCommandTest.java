package us.bringardner.parley.ssh.sftp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.common.keyprovider.KeyPairProvider;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.ssh.client.ClientSession;
import us.bringardner.parley.ssh.client.HostKeyVerifiers;
import us.bringardner.parley.ssh.client.PasswordAuth;
import us.bringardner.parley.ssh.client.SshClient;

/**
 * SFTP over a command (SftpClient.open(session, command)): the server's "exec" request starts a
 * program that speaks SFTP, as sudo -n sftp-server does, instead of the "sftp" subsystem. The
 * server here is MINA's, whose command factory serves SFTP for one command and refuses the rest.
 */
public class SftpOverCommandTest {

	private static final String SFTP_COMMAND = "sudo -n /usr/lib/openssh/sftp-server";

	@TempDir
	static File root;

	private static SshServer sshd;
	private static KeyPair hostKey;
	/** the commands the server was asked to run */
	private static final List<String> asked = new CopyOnWriteArrayList<>();
	private SshClient client;
	private ClientSession session;

	@BeforeAll
	public static void startServer() throws Exception {
		KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
		g.initialize(new ECGenParameterSpec("secp256r1"));
		hostKey = g.generateKeyPair();
		sshd = SshServer.setUpDefaultServer();
		sshd.setHost("localhost");
		sshd.setPort(0);
		sshd.setKeyPairProvider(KeyPairProvider.wrap(hostKey));
		sshd.setPasswordAuthenticator((user, password, s) -> "test".equals(password));
		SftpSubsystemFactory sftp = new SftpSubsystemFactory();
		sshd.setSubsystemFactories(Collections.singletonList(sftp));
		sshd.setFileSystemFactory(new VirtualFileSystemFactory(root.toPath()));
		sshd.setCommandFactory((channel, command) -> {
			asked.add(command);
			if( !SFTP_COMMAND.equals(command)) {
				return null;
			}
			return sftp.createSubsystem(channel);
		});
		sshd.start();
	}

	@AfterAll
	public static void stopServer() throws Exception {
		sshd.stop(true);
	}

	@BeforeEach
	public void connect() throws Exception {
		asked.clear();
		client = new SshClient();
		client.setHostKeyVerifier(HostKeyVerifiers.only(hostKey.getPublic()));
		session = client.connectAndWait("localhost", sshd.getPort());
		session.authenticateAndWait("test", new PasswordAuth("test"));
	}

	@AfterEach
	public void disconnect() {
		client.close();
	}

	/** files are written, listed and read through the command, and the server was asked for exactly it */
	@Test
	public void sftpRunsOverTheCommand() throws Exception {
		byte[] data = "through the command".getBytes(StandardCharsets.UTF_8);
		try (SftpClient sftp = SftpClient.open(session, SFTP_COMMAND)) {
			assertEquals(3, sftp.getServerVersion());
			sftp.mkdir("/cmd");
			try (OutputStream out = sftp.write("/cmd/a.txt", false)) {
				out.write(data);
			}
			assertArrayEquals(data, Files.readAllBytes(new File(root, "cmd/a.txt").toPath()), "on the server's disk");
			try (InputStream in = sftp.read("/cmd/a.txt", 0)) {
				assertArrayEquals(data, in.readAllBytes());
			}
			assertTrue(sftp.stat("/cmd/a.txt").isRegularFile());
			sftp.remove("/cmd/a.txt");
			sftp.rmdir("/cmd");
		}
		assertEquals(Collections.singletonList(SFTP_COMMAND), asked);
	}

	/** the subsystem still works on the same session, and the two can be open together */
	@Test
	public void theSubsystemAndTheCommandShareASession() throws Exception {
		try (SftpClient a = SftpClient.open(session); SftpClient b = SftpClient.open(session, SFTP_COMMAND)) {
			a.mkdir("/both");
			assertTrue(b.stat("/both").isDirectory());
			b.rmdir("/both");
		}
	}

	/** a command the server refuses (sudo asking for a password, no sftp-server) is an error, not a hang */
	@Test
	public void aRefusedCommandIsAnError() throws Exception {
		assertThrows(IOException.class, () -> SftpClient.open(session, "sudo -n /nowhere/sftp-server").close());
		// (the session is still good)
		try (SftpClient s = SftpClient.open(session)) {
			assertEquals(3, s.getServerVersion());
		}
	}
}
