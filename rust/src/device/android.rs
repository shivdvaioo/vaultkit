//! Calls `DeviceKey.kt`, which uses Android Keystore.

use std::{path::PathBuf, sync::OnceLock};

use jni::{
    Env, EnvUnowned, JValue, JavaVM,
    errors::ThrowRuntimeExAndDefault,
    jni_sig, jni_str,
    objects::{JByteArray, JClass, JObject, JString},
    refs::Global,
};
use vaultkit_core::Result;
use zeroize::Zeroizing;

use super::failed;

struct Android {
    vm: JavaVM,
    /// Kept because a thread that starts in Rust cannot look up app classes.
    class: Global<JClass<'static>>,
    folder: PathBuf,
}

static ANDROID: OnceLock<Android> = OnceLock::new();

/// `DeviceKey.initialize` in Kotlin.
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_shivdvaioo_vaultkit_DeviceKey_initialize<'local>(
    mut env: EnvUnowned<'local>,
    class: JClass<'local>,
    folder: JString<'local>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        let android = Android {
            vm: env.get_java_vm()?,
            class: env.new_global_ref(&class)?,
            folder: folder.try_to_string(env)?.into(),
        };
        // A second Flutter engine in the same app calls this again.
        let _ = ANDROID.set(android);
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

pub fn folder() -> Result<PathBuf> {
    Ok(android()?.folder.join("vaultkit"))
}

pub fn wrap(alias: &str, key: &[u8]) -> Result<Vec<u8>> {
    call(|env, class| {
        let alias = env.new_string(alias)?;
        let key = env.byte_array_from_slice(key)?;
        let wrapped = env
            .call_static_method(
                class,
                jni_str!("wrap"),
                jni_sig!("(Ljava/lang/String;[B)[B"),
                &[JValue::Object(&alias), JValue::Object(&key)],
            )
            .and_then(|result| result.l());
        // Java never wipes memory by itself.
        clear(env, &key)?;
        let wrapped = env.cast_local::<JByteArray>(wrapped?)?;
        env.convert_byte_array(&wrapped)
    })
}

pub fn unwrap(alias: &str, wrapped: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    call(|env, class| {
        let alias = env.new_string(alias)?;
        let wrapped = env.byte_array_from_slice(wrapped)?;
        let key: JObject = env
            .call_static_method(
                class,
                jni_str!("unwrap"),
                jni_sig!("(Ljava/lang/String;[B)[B"),
                &[JValue::Object(&alias), JValue::Object(&wrapped)],
            )?
            .l()?;
        if key.is_null() {
            return Ok(None);
        }
        let key = env.cast_local::<JByteArray>(key)?;
        let bytes = Zeroizing::new(env.convert_byte_array(&key)?);
        clear(env, &key)?;
        Ok(Some(bytes))
    })
}

pub fn delete(alias: &str) -> Result<()> {
    call(|env, class| {
        let alias = env.new_string(alias)?;
        env.call_static_method(
            class,
            jni_str!("delete"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[JValue::Object(&alias)],
        )?;
        Ok(())
    })
}

fn android() -> Result<&'static Android> {
    ANDROID
        .get()
        .ok_or_else(|| failed("the plugin is not registered"))
}

fn call<T>(work: impl FnOnce(&mut Env, &JClass<'static>) -> jni::errors::Result<T>) -> Result<T> {
    let android = android()?;
    android
        .vm
        .attach_current_thread(|env| {
            let result = work(env, &android.class);
            // Turns a Java exception into an error with its message.
            env.exception_catch()?;
            result
        })
        .map_err(|error: jni::errors::Error| failed(error))
}

fn clear(env: &mut Env, array: &JByteArray) -> jni::errors::Result<()> {
    let zeros = vec![0; array.len(env)?];
    array.set_region(env, 0, &zeros)
}
