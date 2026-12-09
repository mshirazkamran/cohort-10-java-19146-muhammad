package com.mshiraz.contacts_backend.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.mshiraz.contacts_backend.exception.DuplicateResourceException;
import com.mshiraz.contacts_backend.user.User;
import com.mshiraz.contacts_backend.user.UserRepository;
import com.mshiraz.contacts_backend.user.UserResponse;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

	@Mock
	private UserRepository userRepository;

	@Mock
	private PasswordEncoder passwordEncoder;

	@InjectMocks
	private AuthService authService;

	@Test
	void registersWithEmailAndHashesPassword() {
		when(userRepository.existsByEmail("sam@example.com")).thenReturn(false);
		when(passwordEncoder.encode("secret123")).thenReturn("hashed");
		when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

		UserResponse response = authService.register(
				new RegisterRequest("Sam", "Lee", "  Sam@Example.com ", null, "secret123"));

		ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
		verify(userRepository).save(captor.capture());
		assertThat(captor.getValue().getPasswordHash()).isEqualTo("hashed");
		assertThat(captor.getValue().getPhone()).isNull();
		assertThat(response.email()).isEqualTo("sam@example.com");
	}

	@Test
	void registersWithPhone() {
		when(userRepository.existsByPhone("+923001234567")).thenReturn(false);
		when(passwordEncoder.encode("secret123")).thenReturn("hashed");
		when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

		UserResponse response = authService.register(
				new RegisterRequest("Sam", "Lee", null, "+923001234567", "secret123"));

		assertThat(response.phone()).isEqualTo("+923001234567");
		assertThat(response.email()).isNull();
	}

	@Test
	void rejectsDuplicateEmail() {
		when(userRepository.existsByEmail("sam@example.com")).thenReturn(true);

		assertThatThrownBy(() -> authService.register(
				new RegisterRequest("Sam", "Lee", "sam@example.com", null, "secret123")))
				.isInstanceOf(DuplicateResourceException.class);
		verify(userRepository, never()).save(any());
	}
}
