package com.mshiraz.contacts_backend.auth;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.mshiraz.contacts_backend.exception.DuplicateResourceException;
import com.mshiraz.contacts_backend.user.User;
import com.mshiraz.contacts_backend.user.UserRepository;
import com.mshiraz.contacts_backend.user.UserResponse;

@Service
public class AuthService {

	private static final Logger log = LoggerFactory.getLogger(AuthService.class);

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;

	public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
	}

	@Transactional
	public UserResponse register(RegisterRequest request) {
		boolean usesEmail = request.email() != null && !request.email().isBlank();
		String email = usesEmail ? request.email().trim().toLowerCase() : null;
		String phone = usesEmail ? null : request.phone().trim();

		// check first so we can give a nice message, the unique constraint is the real safety net
		if (usesEmail && userRepository.existsByEmail(email)) {
			throw new DuplicateResourceException("An account with this email already exists");
		}
		if (!usesEmail && userRepository.existsByPhone(phone)) {
			throw new DuplicateResourceException("An account with this phone number already exists");
		}

		User user = new User(request.firstName().trim(), request.lastName().trim(), email, phone,
				passwordEncoder.encode(request.password()));
		User saved = userRepository.save(user);

		// todo: welcome email maybe? not in the requirments so leaving it for now
		log.info("Registered new user id={} via {}", saved.getId(), usesEmail ? "email" : "phone");
		return UserResponse.from(saved);
	}
}
