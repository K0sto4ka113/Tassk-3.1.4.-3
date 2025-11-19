package ru.kata.spring.boot_security.demo.service;

import ru.kata.spring.boot_security.demo.entity.User;
import java.util.List;

public interface UserService {

        User createUser(User user);

        User updateUser(Long id, User user);

        List<User> findAllUsers();

        User findUserById(Long id);

        User findUserByEmail(String email);

        boolean existsUserByEmail(String email);

        void deleteUser(Long id);
}