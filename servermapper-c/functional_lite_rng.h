/**
 * Copyright - xWhitey, 2023-2025.
 * functional_lite_rng.hpp - Our own weird implementation of a Random Number Generator.
 *
 * functional_lite (Various functional implementations (like stb_*)) header file
 * Authors: xWhitey. Refer to common.hpp file for dependencies and their authors.
 * Do not delete this comment block. Respect others' work!
 */

#ifdef FUNCTIONAL_LITE_RNG_HPP_RECURSE_GUARD
#error Recursive header files inclusion detected in functional_lite_rng.hpp
#else //FUNCTIONAL_LITE_RNG_HPP_RECURSE_GUARD

#define FUNCTIONAL_LITE_RNG_HPP_RECURSE_GUARD

#ifndef FUNCTIONAL_LITE_RNG_HPP_GUARD
#define FUNCTIONAL_LITE_RNG_HPP_GUARD
#pragma once

#define Q_RAND_MAX 32767

typedef void* (*pfnMalloc_t)(size_t _Size);
typedef void (*pfnFree_t)(void* _Pointer);

#ifdef __cplusplus

typedef struct CTrustedRandom {
	CTrustedRandom(pfnMalloc_t _Malloc, pfnFree_t _Free);

	~CTrustedRandom();

	void FeedRandWithTime(long long _Time);
	void Seed(int _Position);
	void GenerateNewSeedTable();
	int SeedRand(int _Seed, int _Min, int _Max);
	int Rand(int _Min, int _Max);
private:
	int GenerateSeed();

	int Worker(int _Seed, int _Min, int _Max);

	pfnMalloc_t m_pfnMalloc;
	pfnFree_t m_pfnFree;

	int _m_iSeed, _m_iInvocationCounter;

	//Hardcoded to be with capacity of ARRAYSIZE(_m_a_iDefaultSeedTable) integers!!!
	int* _m_p_iSeedTable = nullptr;

	const static int _m_a_iDefaultSeedTable[1024];
} CTrustedRandom;

extern CTrustedRandom* g_pTrustedRandom;

extern "C"
{
#else //!__cplusplus
//#error C++ compiler required to compile functional_lite_rng.hpp
#endif //__cplusplus

extern void RNG_Init(pfnMalloc_t _Malloc, pfnFree_t _Free);
extern void RNG_FeedRandWithTime(long long _Time);
extern void RNG_Destroy();
extern int RNG_Rand(int _Min, int _Max);

#ifdef __cplusplus
}
#endif //__cplusplus

#endif //FUNCTIONAL_LITE_RNG_HPP_GUARD

#undef FUNCTIONAL_LITE_RNG_HPP_RECURSE_GUARD
#endif //FUNCTIONAL_LITE_RNG_HPP_RECURSE_GUARD