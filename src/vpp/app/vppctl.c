/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Cisco and/or its affiliates.
 */

#include <sys/socket.h>
#include <sys/un.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <signal.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#define DEBUG 0

#if DEBUG
#define TELCMDS
#define TELOPTS
#endif

#include <vppinfra/clib.h>
#include <arpa/telnet.h>
#ifndef STATIC_VPPCTL
#include <vpp/vnet/config.h>
#endif

static char *socket_file_locations[] = {
  "/run/vpp/cli.sock",
  "/var/run/vpp/cli.sock",
  "/var/run/user/%d/vpp/cli.sock",
  "./cli.sock",
};

/* longest IAC sequence held over from one recv to the next; VPP only emits a
 * short TTYPE or NAWS subnegotiation, so a longer tail is malformed */
#define TELNET_PENDING_MAX 64

/* VPP sends the IAC SB TTYPE SEND query once, in the charmode burst at
 * session start (src/vlib/unix/cli.c:3252-3262) and never repeats it, while a
 * peer configured with `unix cli-line-mode` skips that burst entirely
 * (src/vlib/unix/cli.c:3246). So `sent_ttype` may never become true, and the
 * command must not wait on it without a bound. The server's own new-session
 * failsafe emits the prompt one second after the connection
 * (src/vlib/unix/cli.c:1585-1611), which leaves a generous margin on either
 * side of this deadline. */
#define TTYPE_WAIT_SECONDS 5

volatile int window_resized = 0;
struct termios orig_tio;

/* bytes of an IAC sequence cut short by the end of a recv; replayed before
 * the data of the next recv so a split negotiation still completes */
static unsigned char telnet_pending[TELNET_PENDING_MAX];
static int telnet_pending_len = 0;

/* milliseconds left before a deadline, 0 once it has passed. epoll_wait
 * takes a millisecond timeout, so the value is rounded up rather than
 * truncated to keep a live deadline from reading as already expired. */
static int
deadline_remaining_ms (const struct timespec *deadline)
{
  struct timespec now;
  long long seconds;
  long long nanoseconds;

  if (clock_gettime (CLOCK_MONOTONIC, &now) < 0)
    return 0;

  seconds = (long long) deadline->tv_sec - (long long) now.tv_sec;
  nanoseconds = (long long) deadline->tv_nsec - (long long) now.tv_nsec;
  if (seconds < 0 || (seconds == 0 && nanoseconds <= 0))
    return 0;

  return (int) (seconds * 1000 + (nanoseconds + 999999) / 1000000);
}

static void
send_ttype (int sock_fd, int is_interactive)
{
  char *term;
  static char buf[2048];

  /* wipe the buffer so there is no potential
   * for inter-invocation leakage */
  memset (buf, 0, sizeof (buf));

  term = is_interactive ? getenv ("TERM") : "vppctl";
  if (term == NULL)
    term = "dumb";

  /* 4 header bytes plus IAC SE and the terminating NUL; a longer terminal
   * type is cut short so the subnegotiation terminator still fits */
  int term_max = (int) sizeof (buf) - 7;
  int len = snprintf (buf, sizeof (buf),
		      "%c%c%c"
		      "%c%.*s"
		      "%c%c",
		      IAC, SB, TELOPT_TTYPE, 0, term_max, term, IAC, SE);
  /* snprintf returns the length the untruncated string would need; only the
   * bytes actually stored in buf may be sent */
  if (len > (int) sizeof (buf) - 1)
    len = (int) sizeof (buf) - 1;
  if (send (sock_fd, buf, len, 0) < 0)
    {
      perror ("send_ttype");
    }
}

static void
send_naws (int sock_fd)
{
  struct winsize ws;
  static char buf[2048];

  memset (buf, 0, sizeof (buf));
  if (ioctl (STDIN_FILENO, TIOCGWINSZ, &ws) < 0)
    {
      fprintf (stderr, "ioctl(TIOCGWINSZ)");
      return;
    }

  int len = snprintf (buf, sizeof (buf),
		      "%c%c%c"
		      "%c%c%c%c"
		      "%c%c",
		      IAC, SB, TELOPT_NAWS, ws.ws_col >> 8, ws.ws_col & 0xff,
		      ws.ws_row >> 8, ws.ws_row & 0xff, IAC, SE);
  int n_written = write (sock_fd, buf, len);
  if (n_written < len)
    {
      perror ("send_naws");
    }
}

static void
signal_handler_winch (int signum)
{
  window_resized = 1;
}

static void
signal_handler_term (int signum)
{
  tcsetattr (STDIN_FILENO, TCSAFLUSH, &orig_tio);
}

static int
process_input (int sock_fd, unsigned char *rx_buf, int rx_buf_len,
	       int is_interactive, int *sent_ttype)
{
  int i = 0;
  int j = 0;
  int keep = 0; /* bytes of a truncated IAC sequence at the tail */

  while (i < rx_buf_len)
    {
      if (rx_buf[i] == IAC)
	{
	  /* a truncated IAC negotiation needs 2 bytes past i; don't overrun */
	  if (i + 2 >= rx_buf_len)
	    {
	      keep = rx_buf_len - i;
	      break;
	    }
	  if (rx_buf[i + 1] == SB)
	    {
	      char opt = rx_buf[i + 2];
	      int start = i;

	      i += 3;
#if DEBUG
	      if (i < rx_buf_len && rx_buf[i] != IAC)
		{
		  fprintf (stderr, "SB ");
		}
#endif
	      while (i < rx_buf_len && rx_buf[i] != IAC)
		{
#if DEBUG
		  fprintf (stderr, "%02x ", rx_buf[i]);
#endif
		  i++;
		}
#if DEBUG
	      fprintf (stderr, "\n");
#endif
	      /* without the closing IAC SE the subnegotiation is split across
	       * recv boundaries; keep it for the next call */
	      if (i + 1 >= rx_buf_len)
		{
		  keep = rx_buf_len - start;
		  break;
		}
	      i += 2;
	      if (opt == TELOPT_TTYPE)
		{
		  send_ttype (sock_fd, is_interactive);
		  *sent_ttype = 1;
		}
	      else if (is_interactive && opt == TELOPT_NAWS)
		send_naws (sock_fd);
	    }
	  else
	    {
#if DEBUG
	      fprintf (stderr, "IAC at %d, IAC %s %s", i,
		       TELCMD (rx_buf[i + 1]), TELOPT (rx_buf[i + 2]));
#endif
	      i += 3;
	    }
	}
      else
	{
	  /* i is always the same or ahead of j, so at worst this is a no-op */
	  rx_buf[j] = rx_buf[i];
	  i++;
	  j++;
	}
    }

  if (keep > TELNET_PENDING_MAX)
    keep = 0; /* malformed; drop it instead of growing unbounded */
  if (keep)
    {
      memcpy (telnet_pending, rx_buf + rx_buf_len - keep, keep);
      telnet_pending_len = keep;
    }
  return j;
}

#if !defined(STATIC_VPPCTL) && defined(CLIB_SANITIZE_ADDR)
/* default options for Address Sanitizer */
const char *
__asan_default_options (void)
{
  return VPP_SANITIZE_ADDR_OPTIONS;
}
#endif /* CLIB_SANITIZE_ADDR */

int
main (int argc, char *argv[])
{
  struct epoll_event event;
  struct sigaction sa;
  struct termios tio;
  int efd = -1;
  char *cmd = 0;
  unsigned long cmd_len = 0;
  int do_quit = 0;
  int is_interactive = 0;
  int acked = 1;		/* counts messages from VPP; starts at 1 */
  int sent_ttype = 0;
  int ttype_expired = 0;
  struct timespec ttype_deadline = { 0 };
  char *sock_fname = 0;
  int sock_fd = -1;
  int error = 0;
  int arg = 0;

  /* process command line */
  argc--;
  argv++;

  if (argc > 1 && strncmp (argv[0], "-s", 2) == 0)
    {
      sock_fname = argv[1];
      argc -= 2;
      argv += 2;
    }

  if (!sock_fname)
    {
      int i;
      static char user_socket[128];

      for (i = 0; i < ARRAY_LEN (socket_file_locations); i++)
	{
	  char *path = socket_file_locations[i];

	  if (strstr (path, "%d"))
	    {
	      snprintf (user_socket, sizeof (user_socket), path, getuid ());
	      path = user_socket;
	    }

	  if (access (path, F_OK) == 0)
	    {
	      sock_fname = path;
	      break;
	    }
	}

      if (!sock_fname)
	{
	  fprintf (stderr, "Could not find VPP CLI socket\n");
	  exit (1);
	}
    }

  struct sockaddr_un saddr = { 0 };
  saddr.sun_family = AF_UNIX;

  if (strlen (sock_fname) > sizeof (saddr.sun_path) - 1)
    {
      perror ("socket path too long");
      exit (1);
    }

  strncpy (saddr.sun_path, sock_fname, sizeof (saddr.sun_path) - 1);

  sock_fd = socket (AF_UNIX, SOCK_STREAM, 0);
  if (sock_fd < 0)
    {
      perror ("socket");
      exit (1);
    }

  if (connect (sock_fd, (struct sockaddr *) &saddr, sizeof (saddr)) < 0)
    {
      perror ("connect");
      exit (1);
    }

  /* start the TTYPE wait from the connection, so the deadline covers the
   * whole pre-command phase rather than only the first loop iteration */
  if (clock_gettime (CLOCK_MONOTONIC, &ttype_deadline) < 0)
    {
      error = errno;
      perror ("clock_gettime");
      goto done;
    }
  ttype_deadline.tv_sec += TTYPE_WAIT_SECONDS;

  for (arg = 0; arg < argc; arg++)
    {
      cmd_len += strlen (argv[arg]) + 1;
    }
  if (cmd_len > 0)
    {
      cmd_len++; // account for 0 at end
      cmd = malloc (cmd_len);
      if (!cmd)
	{
	  error = errno;
	  perror ("malloc failed");
	  goto done;
	}
      memset (cmd, 0, cmd_len);
      unsigned long space_left = cmd_len - 1; // reserve space for 0 at end
      while (argc--)
	{
	  strncat (cmd, *argv, space_left);
	  space_left -= strlen (*argv);
	  ++argv;
	  strncat (cmd, " ", space_left);
	  --space_left;
	}
      cmd[cmd_len - 2] = '\n';
      cmd[cmd_len - 1] = 0;
    }

  is_interactive = isatty (STDIN_FILENO) && cmd == 0;

  if (is_interactive)
    {
      /* Capture terminal resize events */
      memset (&sa, 0, sizeof (struct sigaction));
      sa.sa_handler = signal_handler_winch;
      if (sigaction (SIGWINCH, &sa, 0) < 0)
	{
	  error = errno;
	  perror ("sigaction for SIGWINCH");
	  goto done;
	}

      /* Capture SIGTERM to reset tty settings */
      sa.sa_handler = signal_handler_term;
      if (sigaction (SIGTERM, &sa, 0) < 0)
	{
	  error = errno;
	  perror ("sigaction for SIGTERM");
	  goto done;
	}

      /* Save the original tty state so we can restore it later */
      if (tcgetattr (STDIN_FILENO, &orig_tio) < 0)
	{
	  error = errno;
	  perror ("tcgetattr");
	  goto done;
	}

      /* Tweak the tty settings */
      tio = orig_tio;
      /* echo off, canonical mode off, ext'd input processing off */
      tio.c_lflag &= ~(ECHO | ICANON | IEXTEN);
      tio.c_cc[VMIN] = 1;	/* 1 byte at a time */
      tio.c_cc[VTIME] = 0;	/* no timer */

      if (tcsetattr (STDIN_FILENO, TCSAFLUSH, &tio) < 0)
	{
	  error = errno;
	  perror ("tcsetattr");
	  goto done;
	}
    }

  efd = epoll_create1 (0);

  /* register STDIN */
  if (cmd == 0)
    {
      event.events = EPOLLIN | EPOLLPRI | EPOLLERR;
      event.data.fd = STDIN_FILENO;
      if (epoll_ctl (efd, EPOLL_CTL_ADD, STDIN_FILENO, &event) != 0)
	{
	  /* ignore EPERM; it means stdin is something like /dev/null */
	  if (errno != EPERM)
	    {
	      error = errno;
	      fprintf (stderr, "epoll_ctl[%d]", STDIN_FILENO);
	      perror (0);
	      goto done;
	    }
	}
    }

  /* register socket */
  event.events = EPOLLIN | EPOLLPRI | EPOLLERR;
  event.data.fd = sock_fd;
  if (epoll_ctl (efd, EPOLL_CTL_ADD, sock_fd, &event) != 0)
    {
      error = errno;
      fprintf (stderr, "epoll_ctl[%d]", sock_fd);
      perror (0);
      goto done;
    }

  while (1)
    {
      int n;
      static int sent_cmd = 0;
      int timeout = -1;

      if (window_resized)
	{
	  window_resized = 0;
	  send_naws (sock_fd);
	}

      /* Until the TTYPE query arrives, wait with a deadline instead of
       * blocking forever. Once it expires the command is sent anyway: the
       * server runs it either way, and an un-negotiated session only loses
       * the prompt and echo cosmetics. */
      if (!sent_ttype && !ttype_expired)
	{
	  timeout = deadline_remaining_ms (&ttype_deadline);
	  if (timeout == 0)
	    {
	      ttype_expired = 1;
	      timeout = -1;
	      fprintf (stderr, "vppctl: no terminal-type query from the peer; "
			       "continuing without telnet negotiation\n");
	    }
	}

      /* The command is written here, at the top of the loop, so the gate is
       * serviced both when a socket read completes the negotiation and when
       * the TTYPE deadline expires without any event at all. Waiting for
       * `sent_ttype` keeps the session line-by-line at the VPP end and avoids
       * prompts and echoing; after the deadline the command is sent anyway,
       * because the server runs it regardless. */
      if (cmd && !sent_cmd && (sent_ttype || ttype_expired))
	{
	  int n_written = write (sock_fd, cmd, strlen (cmd) + 1);
	  sent_cmd = 1;
	  if (n_written < strlen (cmd))
	    {
	      error = errno;
	      perror ("write command");
	      goto done;
	    }
	  do_quit = acked; /* quit after the next response */
	}

      if ((n = epoll_wait (efd, &event, 1, timeout)) < 0)
	{
	  /* maybe we received signal */
	  if (errno == EINTR)
	    continue;

	  error = errno;
	  perror ("epoll_wait");
	  goto done;
	}

      if (n == 0)
	continue;

      if (event.data.fd == STDIN_FILENO && cmd == 0)
	{
	  int n;
	  char c[100];

	  /* stdin is ignored until the session is ready for it: either the
	   * TTYPE exchange completed the negotiation, or the deadline passed
	   * and the peer will never negotiate */
	  if (!sent_ttype && !ttype_expired)
	    continue;		/* not ready for this yet */

	  n = read (STDIN_FILENO, c, sizeof (c));
	  if (n > 0)
	    {
	      int n_written = write (sock_fd, c, n);
	      if (n_written < n)
		error = errno;
	      if (error)
		goto done;
	    }
	  else if (n < 0)
	    fprintf (stderr, "read rv=%d", n);
	  else
	    {
	      /* EOF leaves stdin level-triggered readable forever; drop it from
	       * the epoll set so epoll_wait cannot spin on it. ENOENT means the
	       * EPERM path above never registered stdin, so there is nothing to
	       * remove. A tty that reached EOF is gone, and VPP sends it no NUL
	       * acknowledgement to drive the quit gate, so leave now; a pipe may
	       * still have command output to drain, so keep the ack-gated quit. */
	      if (epoll_ctl (efd, EPOLL_CTL_DEL, STDIN_FILENO, 0) != 0 && errno != ENOENT)
		{
		  error = errno;
		  perror ("epoll_ctl del stdin");
		  goto done;
		}
	      if (is_interactive)
		break;
	      do_quit = 1;
	    }
	}
      else if (event.data.fd == sock_fd)
	{
	  unsigned char rx_buf[256];
	  int rx_len = telnet_pending_len;
	  int nread;

	  memset (rx_buf, 0, sizeof (rx_buf));

	  /* replay the tail of an IAC sequence split by the previous recv */
	  if (rx_len)
	    {
	      memcpy (rx_buf, telnet_pending, rx_len);
	      telnet_pending_len = 0;
	    }

	  nread = recv (sock_fd, rx_buf + rx_len, sizeof (rx_buf) - rx_len, 0);

	  if (nread < 0)
	    error = errno;
	  if (error)
	    break;

	  if (nread == 0)
	    break;

	  nread += rx_len;

	  int len = process_input (sock_fd, rx_buf, nread, is_interactive,
				   &sent_ttype);

	  if (len > 0)
	    {
	      unsigned char *p = rx_buf, *q = rx_buf;

	      while (len)
		{
		  /* Search for and skip NUL bytes */
		  while (q < (p + len) && *q)
		    q++;

		  n = write (STDOUT_FILENO, p, q - p);
		  if (n < 0)
		    {
		      error = errno;
		      perror ("write");
		      goto done;
		    }

		  while (q < (p + len) && !*q)
		    {
		      q++;
		      acked++;	/* every NUL is an acknowledgement */
		    }
		  len -= q - p;
		  p = q;
		}
	    }

	  if (do_quit && do_quit < acked)
	    {
	      /* Ask the other end to close the connection */
	      char quit_str[] = "quit\n";
	      int n_quit = write (sock_fd, quit_str, strlen (quit_str));
	      if (n_quit < strlen (quit_str))
		{
		  error = errno;
		  perror ("write quit");
		}
	      do_quit = 0;
	    }
	}
      else
	{
	  error = errno;
	  perror ("unknown fd");
	  goto done;
	}
    }

  close (sock_fd);

done:
  free (cmd);
  if (efd > -1)
    close (efd);

  if (is_interactive)
    tcsetattr (STDIN_FILENO, TCSAFLUSH, &orig_tio);

  if (error)
    {
      return 1;
    }

  return 0;
}
